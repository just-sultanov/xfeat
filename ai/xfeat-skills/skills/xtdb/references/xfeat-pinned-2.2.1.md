# XFeat pinned XTDB 2.2.1 reference

XFeat-only reference. It pins the XTDB version, source precedence, verified evidence, and upstream deltas for the XFeat repository. General XTDB behavior lives in the other reference files; where this file and upstream documentation disagree, this file and the local XFeat sources take precedence.

## Contents

- [Pinned version and image](#pinned-version-and-image)
- [Authoritative sources and precedence](#authoritative-sources-and-precedence)
- [Upstream documentation snapshot](#upstream-documentation-snapshot)
- [Verified facts from Block 0 spikes](#verified-facts-from-block-0-spikes)
- [Upstream versus XFeat discrepancies](#upstream-versus-xfeat-discrepancies)
- [Why ADBC and Flight SQL are not used](#why-adbc-and-flight-sql-are-not-used)
- [2.2.2 and later trap list](#222-and-later-trap-list)
- [Requires verification register](#requires-verification-register)
- [Local evidence index](#local-evidence-index)

## Pinned version and image

- **Version:** XTDB `2.2.1` (MPL-2.0; JVM/Arrow/S3; bitemporal single source of truth for domain data and history per `docs/adr/0001-xtdb-postgres-ssot.md` and `docs/adr/0002-xtdb-isolation-modes-and-worm-audit.md`).
- **Pinned image everywhere in `deploy/docker-compose.dev.yml`, the integration fixtures and the system suites:**
  `ghcr.io/xtdb/xtdb-aws:2.2.1@sha256:2d0dd1d7cf24b98651c323e6cf3d1dfc173edd1bb921e7423cfbeb3ecc3e7d9c`
- The image reports `Starting 2.2.1 [73ec0f0]` at startup. The `xtdb-aws` variant is used because the standalone image does not include the Kafka log module (`docs/spikes/XF-1.md`).
- Companion pinned stack: Apache Kafka `4.4.0` (`sha256:833b867a...`), SeaweedFS `4.59` (`sha256:99e4fa17...`), PostgreSQL `19` + `pgvector 1.0` (`pgvector/pgvector:1.0.0-pg19@sha256:98295009...`), Keycloak `26.8.4`, Caddy `2.11.9`; Rust `1.100.1`, `tokio-postgres 0.7.19`, `deadpool-postgres 0.15.0`, `chrono 0.4.46`, `uuid 1.30.0`, `serde_json 1.0.157`. Exact pins are a compatible verified set; floating `latest` is forbidden and upgrades require re-verification of the semantics in this file.
- Full pin and verification register: `docs/reference/sources.md`; local upstream-delta register: `docs/reference/xtdb-upstream-deltas.md`; deployment configuration: `deploy/xtdb/config.yaml`, `deploy/docker-compose.dev.yml`.

## Authoritative sources and precedence

Read sources in this order; earlier sources win on conflict:

1. `docs/reference/review-r7.md` and `docs/reference/review-controls.md` — normative revision-7 contracts.
2. `docs/architecture/*` (notably `data-and-storage.md`, `security.md`, `privacy-and-erasure.md`, `api-contracts.md`), `docs/adr/*` (notably `0002-xtdb-isolation-modes-and-worm-audit.md`), `docs/reference/database/xtdb-schema.sql`, `docs/domain-model.md`, `docs/process/dr-runbook.md`, `docs/reference/sources.md`, and `docs/spikes/XF-*.md` — local architecture, schema, runbooks, and verified spike evidence.
3. Upstream XTDB documentation snapshot (see below) — orientation only for the pinned version; it describes `main`, not necessarily 2.2.1.

On any XTDB image bump (any change to tag or digest), follow the re-verification trigger in `docs/reference/xtdb-upstream-deltas.md`: re-check every row in the discrepancy register and the `[REQUIRES VERIFICATION]` items against the new pinned image and new upstream documentation snapshot before widening the pin, update both the register and this skill, and require a spike on the pinned image plus synchronization with the owning task and affected `R7-*` review control for any behavior change.

## Upstream documentation snapshot

- The upstream tree at [`docs/src/content/docs` at commit `115c2c2d76b6bda3200ae979e1be377e5be6c432`](https://github.com/xtdb/xtdb/tree/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs) (2026-12-24) contains 108 files, including 92 Markdown/MDX documentation pages. The comparison against XFeat evidence is the local register `docs/reference/xtdb-upstream-deltas.md` (provenance: repository issue #103 in `just-sultanov/xfeat`).
- Several pages already carry `v2.2.2` changelog entries; the snapshot contains no `v2.3.0` material. This is an immutable snapshot of upstream `main`, not a 2.2.1 specification.
- Personal reading notes are transient and not part of the repository; use the local evidence files listed below for durable links.

## Verified facts from Block 0 spikes

All verified on the pinned XTDB `2.2.1` image.

### XF-2 — pgwire, types, dynamic `ATTACH`/`DETACH`, authz (`docs/spikes/XF-2.md`)

- `tokio-postgres 0.7.19` + `deadpool-postgres 0.15.0` (`RecyclingMethod::Fast`) work with 0 protocol errors; 11 unit tests and 5 integration tests passed. Plan B2a/B2b not activated.
- Type mapping observed on pgwire:
  - `UUID` (OID 2950) -> `uuid::Uuid`, with parameters passed as text `$1::UUID`; binary `Uuid` parameters are rejected.
  - `TIMESTAMPTZ` (1184) -> `chrono::DateTime<Utc>`, text parameter `$1::TIMESTAMPTZ` (binary rejected).
  - `BIGINT` (20) -> `i64`, text parameter `$1::BIGINT` (binary rejected).
  - `VARCHAR[]` (`_text`, 1009) -> `Vec<String>` works directly; `BIGINT[]` (`_int8`, 1016) -> `Vec<i64>` works directly.
  - UUID arrays report `json` OID 114 (not a native `uuid[]`; not used for JSON contracts).
  - There is no `JSON` type; `CAST(... AS JSON)` is a parse error. Keep JSON in JSON-encoded `VARCHAR` strings parsed with `serde_json`; field names do not use `_json` suffixes.
  - Native `RECORD`/`OBJECT` cast to `VARCHAR` returns EDN-like text (for example `{"owner" "team-a", "levels" [1 2]}`), not JSON.
- `INSERT INTO ... RECORDS { ... }`, `FOR SYSTEM_TIME AS OF $1::TIMESTAMPTZ FOR VALID_TIME AS OF $1::TIMESTAMPTZ WHERE _id = $2::UUID`, and `_system_from` -> `DateTime<Utc>` work with text parameters; querying before insertion returns 0 rows.
- Repeated `ATTACH DATABASE` raises `xtdb/db-exists` (`Database already exists`, SQLSTATE `XX000`); XFeat explicitly classifies that error as idempotent success.
- `DETACH DATABASE` returns once the database is hidden from queries; immediate re-attach raises `xtdb/db-being-detached`; a bounded 20 ms retry succeeded after 18-19 attempts (~475-520 ms) and preserved rows. `!Local` teardown completed within ~5 ms and did not hit the transient error in tests.
- XTDB 2.2.1 has no public teardown-complete API. A non-destructive probe works: `ATTACH DATABASE <db> WITH $$ partitions: 2 $$` reports `xtdb/db-exists` while attached, `xtdb/db-being-detached` while detaching, and `xtdb/multi-partition-not-yet-enabled` once teardown completes. Kafka-backed teardown measured ~472-485 ms.
- `DETACH` does not delete S3 objects or Kafka topics; deleting organization A's prefix left organization B's prefix objects and data intact.
- `diskCache` is node-level and shared across databases; detaching does not remove cached files.
- A failed `ATTACH` open (for example an unknown S3 remote) returns `xtdb.error/unknown` with `Failed to open database`, leaves the `AttachDatabase` message in the primary source log, and makes subsequent primary writes fail with `Ingestion stopped`; repeating `ATTACH` does not recover. `XTDB_SKIP_TXS` skips transaction messages, not attach messages. Preflight log/storage reachability before attaching.
- Authz in 2.2.1: with `!UserList`, wrong passwords are rejected (`xtdb.authn/failed`); `pg_user` reports `xtdb` as `usesuper = true` and `alice` as `usesuper = false`. Non-superuser `alice` can `ATTACH`/`DETACH`, write, query, and read another attached database with a qualified name. `GRANT`/`REVOKE` are superuser-only and primary-database-only; role membership (`pg_auth_members`/`xt.role_membership`) grants no object privileges and does not restrict cross-database access. There is no `REVOKE ATTACH DATABASE` and no per-database privilege check.
- The pgwire router prototype parses the startup packet, answers SSL/GSSENC with `N` (plaintext), defaults a missing database to the user name, rejects non-allowlisted `(user, database)` with FATAL `3D000`, and forwards allowed traffic. The allowlist is connection-level only.

### XF-3 — concurrent `ASSERT`, `ERASE`, compaction, `AS OF` (`docs/spikes/XF-3.md`)

- `idempotency_records` concurrency: 10 clients x 10 same-hash and 10 mixed-hash rounds produced deterministic outcomes (10 same-hash rounds: exactly 1 commit and 9 `xtdb/assert-failed` conflicts per round; mixed hash: 4 replays and 5 simulated `409`; expired keys allow overwrite). Failed `ASSERT` transactions are recorded in `xt.txs` with `committed = false` and the assertion message in `error`; pgwire exposes SQLSTATE `EP0004` with detail JSON `"code":"xtdb/assert-failed"` plus the message.
- `ERASE FROM idempotency_records WHERE _id = ...` removes the record from current state, `FOR ALL VALID_TIME FOR ALL SYSTEM_TIME`, and `FOR SYSTEM_TIME AS OF <before ERASE>`; re-inserting with `ASSERT NOT EXISTS` succeeds without resurrecting the old body.
- `dag_versions` CAS with 20 writers x 10 edges (200 edges): 200 committed, 301 conflicts over 501 attempts (60.08%), 73.58 tx/s, attempt p50 7.88 ms / p95 17.70 ms / p99 28.27 ms, 0 cycles, final version 200; cycle race commits exactly one direction per pair. Retry uses capped exponential backoff with equal jitter: `cap = min(125 ms, 25 ms * 2^(retry-1))`, delay in `[cap/2, cap]`.
- Compaction confirmation mechanism on 2.2.1 (no per-erasure completion API): verify absence in current state, `FOR ALL VALID_TIME FOR ALL SYSTEM_TIME`, and prior `AS OF`; wait for `xtdb_block_last_upload_time_seconds{db=...}` to advance strictly beyond the erasure commit epoch; wait for `compactor_job_timer_seconds_count` to advance past the pre-erasure baseline and `compactor_jobs_available` to return to `0`. Observed wait 2.07 s.
- Object-store boundary: new compacted L1 files omit the erased marker, but superseded L0/L1 files still contain it until XTDB garbage collection (`garbageCollector.blocksToKeep` default 10, `garbageLifetime` default 24 h). Do not describe `xtdb_compacted` as immediate physical destruction of all superseded objects.
- `FOR SYSTEM_TIME AS OF` on 10,000 records (100 full scans, 200 point lookups): full scan p95 5.19 ms, point lookup p95 6.76 ms (DoD <= 60 ms).

### XF-4 — `X-Tx-Id`, `xt.txs`, Projector, `XTDB_SKIP_DBS` (`docs/spikes/XF-4.md`)

- A fresh `organization_<uuid_with_underscores>` database starts `xt.txs._id` at `0`. `BEGIN READ WRITE WITH (METADATA = { xfeat_request_id: '...', event_batch_id: '...' })` stores the map in `xt.txs.user_metadata`; after `COMMIT` the transaction `_id` is read from `xt.txs` by the unique correlation. `SHOW AWAIT_TOKEN` returns an opaque base64 token usable with `BEGIN READ ONLY WITH (AWAIT_TOKEN = '...')` as a visibility barrier, not a numeric transaction ID.
- `xt.txs.user_metadata` is a native struct/record over pgwire; `CAST(user_metadata AS VARCHAR)` renders EDN-like text usable with equality/`LIKE`. Safe projections are `CAST(_id AS BIGINT)`, `CAST(system_time AS VARCHAR)`, `CAST(committed AS VARCHAR)`, `CAST(error AS VARCHAR)`, `CAST(user_metadata AS VARCHAR)`.
- `xt.txs` on 2.2.1 has `_id`, `committed`, `error`, `system_time`, `user_metadata`; there is no `_system_from` column.
- Under 16 concurrent writers x 5 transactions plus aborted transactions, 281 observer snapshots saw no late lower `_id`; 86 rows had 86 distinct `system_time` values strictly increasing with `_id`; `domain_events` joined on `_system_from = xt.txs.system_time` returned each history row exactly once and `event_batch_id` matched `user_metadata`. `_id` is not gapless (it is the log message ID; observations include 0 -> 739 and applying 8 transactions up to `_id` 26).
- Aborted `committed = false` transactions have a non-empty terminal `error`, unique `system_time`, and no `domain_events`; they can advance `last_applied_tx_id` as empty transactions once terminality is confirmed.
- Two-step Projector SQL (see `docs/architecture/data-and-storage.md` 4.2): step 1 selects whole `xt.txs` rows with `_id > $last_tx_id ORDER BY _id ASC LIMIT $tx_batch_limit` (without `committed = true` filtering, so the prefix stays continuous across aborted `ASSERT` conflicts); step 2 reads all `domain_events` for the selected `[min_tx_id, max_tx_id]` range with `FOR ALL SYSTEM_TIME FOR ALL VALID_TIME`, joining on `_system_from = system_time`, with `committed = true` filtering and whole-transaction batching. A transaction with 12 events applied in full under a limit of 4. Poison events block `last_applied_tx_id` while `last_observed_tx_id` advances; empty `ERASE` transactions advance applied only after confirmation. Initial watermark sentinel is `-1` (not `0`), because `_id` starts at `0` and `_id > cursor` would skip transaction 0.
- `XTDB_SKIP_DBS` was verified on a local-log secondary: without it startup fails on an empty `organization_b` log; with it, `organization_a` remains readable and writable while `organization_b` is dormant and excluded; restoring the log and removing the variable resumes both. Permanent `DETACH` while dormant was not exercised; out-of-sync-log epoch recovery is documented separately.

### XF-9 — backup/restore, WORM, purge, `DETACH` teardown (`docs/spikes/XF-9.md`)

- SeaweedFS `4.59` `xfeat-audit-worm` created with Object Lock (`-withLock`): COMPLIANCE mode, legal hold, delete/bypass/shorten/mode-switch denials (`403`), signed Erasure Ledger segments with deterministic event IDs, checksums, Ed25519 signatures, read-after-write receipts, and fail-closed tamper rejection.
- Organization purge through the PostgreSQL 19 reference functions: `ERASE` current/history/`AS OF` all 0; compaction confirmation via the XF-3 metric mechanism; `DETACH` returned in ~14 ms while teardown was confirmed after 16 probes (~434 ms); 44 organization A prefix objects remained after `DETACH` and were deleted after teardown; organization A Kafka topics were deleted; organization B's 32 XTDB objects, Kafka topics, and rows were preserved; the organization XTDB storage key reference was captured before `ERASE` and destroyed after.
- Shared `diskCache` (`/var/lib/xtdb/buffers`): an erased-organization marker was present before purge; deleting cache files under a running node made a neighboring database query fail with `xtdb.error/unknown` on a missing cached Arrow file; wiping the cache and restarting recovered organization B from its Kafka/S3 state with no erased marker reappearing. Never delete live shared cache files under a running node; wipe with restart or isolate per-organization caches.
- Coordinated backup/restore drill: `pg_basebackup` + WAL archive, Kafka log volume, and SeaweedFS data volume (`xfeat-blobs` + `xfeat-xtdb`) restored from a pre-erasure point; the independent WORM instance was never restored; replaying the external Erasure Ledger before traffic repeated `ERASE` + compaction, PG cleanup, subject key destruction, blob deletion, and tombstones, yielding `resurrection=false`.
- The pinned Kafka `4.4.0` image defaults to `/tmp/kafka-logs` unless `KAFKA_LOG_DIRS` is set; `deploy/docker-compose.dev.yml` sets `KAFKA_LOG_DIRS=/var/lib/kafka/data`.
- Profile RPO/RTO are conditional: `team` RPO <= 5 min / RTO <= 30 min require continuous WAL archiving, replicated Kafka, S3 checkpointing; `single-node` promises RPO <= 5 min only with independent continuous backup of PG WAL and the XTDB `!Local` log. The spike validates mechanics, not production cadence.

### XF-14 — core launch gate (`docs/spikes/XF-14.md`)

- Go for Core v0.1 (`Ready for Implementation`); Block 1 opens with `XF-15`.
- Plan B2a (Arrow Flight/HTTP XTDB transport), B2b (PostgreSQL-only SSoT), and B4 (dedicated S3 WORM perimeter) are not activated. B3 remains pending `XF-11`, B5 pending `XF-12` for Windows.
- Q8 resolves to coordinated PITR + external Erasure Ledger replay; `XF-60` owns automated backup/restore scripts and measured profile RPO/RTO. Residual items remain with `XF-17`, `XF-18`, `XF-30`, `XF-43`, and `XF-60`.

### XF-17 — tenant router, repository, WORM exporter (`docs/spikes/XF-17.md`)

- `XtdbTenantRouter` provisions `shared_cluster`/`kafka` with `log: !Kafka`, full-UUID topic names and prefix `organizations/<full-uuid>`, and `dedicated_cluster`/`local` with `log: !Local` and paths `organizations/<full-uuid>/log` and `/storage`. Code and reference schema (`crates/xfeat-xtdb/src/attach.rs`, `docs/reference/database/xtdb-schema.sql`) define per-organization topics as `xtdb-organization-<organization_id>` and `xtdb-organization-<organization_id>-replica`; the XF-17 report prose uses a shortened topic form and is stale relative to code/schema.
- Repeating `ATTACH` raises `xtdb/db-exists`, which the router maps to `AlreadyAttached`; failed initialization after a fresh attach triggers a compensating `DETACH`, the teardown probe observes `xtdb/multi-partition-not-yet-enabled`, and re-provisioning succeeds.
- Atomic domain mutations require non-empty `domain_events` and `audit_events` in the same transaction; `run_transitions` replay returns the saved response for a repeated `T1` after `T2` without adding rows; `idempotency_records` replays stored responses, returns 409 on `request_hash` mismatch, and overwrites expired keys; concurrent `dag_versions` CAS rejects cycles.
- `S3BlobStore` uses prefix `organizations/<organization_id>/` and two-phase `s3_blob_references` `pending -> pinned`; keys outside the organization prefix, path traversal, and foreign keys are rejected.
- `WormAuditExporter` reads `audit_events` joined to `xt.txs` ordered by `(tx_id, _id)`, writes deterministic zstd JSONL segments `organizations/<organization_id>/audit/segments/<from_seq>-<to_seq>.jsonl.zst` with Ed25519-signed manifests and key IDs to `xfeat-audit-worm`, is restart-idempotent, and fails closed on tamper/missing keys.
- `/healthz/ready` did not respond on an empty primary Kafka database (`startup targets: {"xtdb" [0]}`); the test waits for the `Node started` log line. Production readiness/failover semantics remain open.

### XF-18 — Projector, Reconciler, leader leases, failover (`docs/spikes/XF-18.md`)

- `leader_leases` uses TTL 15 s / heartbeat 3 s; run lease 25 s and claim expiry 15 s are distinct constants; `/readyz` and leader-gated loops include `WormAuditExporter`; writing PG transactions verify the leader epoch.
- Two-step Projector under `xfeat_projector`: a 6-event transaction applied whole under `tx_batch_limit = 2`; pre-projection `ERASE` skips safely with `xfeat_projector_erased_skip_total`; poison event after 3 attempts writes `projector_dead_letter`, sets `blocked_at_tx_id`, stops `last_applied_tx_id`, lets `last_observed_tx_id` advance, sets organization `projection_status = 'degraded'`; stale reads return 200 + `X-Stale-Read`/`X-Watermark-Tx-Id` when `X-Allow-Stale-Read=true`, otherwise 504 + `Retry-After: 1`; `ASSERT` conflicts advance applied after terminal confirmation; PG serialization `40001`/`40P01` restarts the whole batch transaction; Reconciler replays DLQ batches and runs 24 h + daily checks.
- SIGKILL leader failover measured ~14.9 s (remaining lease + detection/promotion); standby takes over after `lease_expires_at < database_now()`, epoch increments, projections and WORM export recover without duplicates or gaps.
- `/healthz/ready` behavior on an empty primary Kafka database is unchanged; production composite readiness remains `XF-30`/`XF-60`.

## Upstream versus XFeat discrepancies

The full durable register is `docs/reference/xtdb-upstream-deltas.md` (provenance: repository issue #103). Condensed summary:

- **D1 — Upstream snapshot includes 2.2.2 material; XFeat pins 2.2.1.** Pages at the snapshot commit include 2.2.2 changelogs (config/compactor format, SQL queries/outer joins/UNNEST naming, data types, aggregates, table functions, URI, XTQL `left-join`); the snapshot contains no 2.3.0 material, and `ops/config.md` documents the v2.2.2 compactor historical format with an early 2.2.1 opt-in (`XTDB_COMPACTOR_221_OPT_IN=true`). XFeat spike evidence is 2.2.1 only. Impact: exclude 2.2.2+ syntax/configuration from XFeat guidance; re-verify on upgrade.
- **D2 — `ERASE` is logically irrevocable but superseded object-store files persist until GC.** Upstream states `ERASE` removes documents for all valid/system time; XF-3/XF-9 verify immediate logical absence and clean new compacted files, but old L0/L1 files retain erased bytes until `garbageCollector.blocksToKeep` (10) and `garbageLifetime` (24 h). There is no per-erasure compaction-complete API. Impact: never claim immediate physical destruction; require absence queries, block-upload timestamp, compactor metrics, and GC/prefix cleanup where physical destruction is claimed (`XF-43`/`XF-9`).
- **D3 — Role membership grants no object privileges; no `REVOKE ATTACH DATABASE`.** Upstream authorization docs describe `GRANT`/`REVOKE` roles and `xt.role_membership` and can read as table authorization. XF-2 verifies roles are recorded but grant no object privileges and do not restrict cross-database access. Impact: never present XTDB roles as tenant isolation; use the `XtdbClient` validator, optional pgwire router allowlist, and `dedicated_cluster` (`docs/adr/0002-xtdb-isolation-modes-and-worm-audit.md`, `docs/architecture/security.md`).
- **D4 — Cross-database queries are supported upstream but forbidden in XFeat application SQL.** Upstream documents three-part `database.schema.table` queries. XFeat's `XtdbClient` static validator rejects cross-database qualified references and `ATTACH`/`DETACH` (`crates/xfeat-xtdb/src/client.rs`, `docs/spikes/XF-17.md`), and architecture requires reconnecting to the organization database. Impact: route to the correct database connection/pool; never use cross-database names in application SQL.
- **D5 — `DETACH` returns before teardown; permanent dormant removal is not verified by XFeat.** Upstream documents asynchronous `DETACH` and permanent removal of a dormant database. XF-9 measured return in ~14 ms versus teardown after 16 probes (~434 ms); XF-4 did not exercise permanent dormant `DETACH`. `DETACH` leaves S3 prefixes, Kafka topics, and shared `diskCache` entries; deleting cache files under a running node breaks neighboring databases. Impact: never set `storage_detached_at` on command return; require the teardown probe plus explicit cleanup; mark permanent dormant `DETACH` as `[REQUIRES VERIFICATION]` (`XF-43`/`XF-9`).
- **D6 — Configuration snippets are inconsistent and must be validated on 2.2.1.** Upstream `about/dbs-in-xtdb.md` shows `storage: !S3`, while `ops/config/storage.md` shows `storage: !Remote` with `objectStore: !S3` and top-level `diskCache`. XFeat's verified `deploy/xtdb/config.yaml` and fixtures use `storage: !Remote` + `objectStore: !S3` with top-level `diskCache`. Impact: do not copy upstream `ATTACH` snippets without validating on the pinned image; keep the verified shape.
- **D7 — `/healthz/ready` did not respond on an empty primary Kafka database.** Upstream documents started/alive/ready with critical database semantics. XF-17/XF-18 observed `/healthz/ready` not returning on an empty primary Kafka database while pgwire and the node were healthy; XFeat waits for `Node started`. XFeat does not mark secondary organizations `critical: true`. Impact: do not treat `/healthz/ready` as the sole startup gate for team Kafka/S3; production composite readiness remains `XF-30`/`XF-60`.
- **D8 — Backup/restore differs: upstream storage-first with optional log vs XFeat coordinated restore and mandatory Erasure Ledger replay.** Upstream says storage is primary and log backup is optional for lower RPO; back up storage before log and bump/reset the epoch on mismatch. XFeat `docs/process/dr-runbook.md` and XF-9 require coordinated restoration of PostgreSQL, XTDB log, XTDB S3, and SeaweedFS data state (`xfeat-blobs` + `xfeat-xtdb`), plus mandatory external Erasure Ledger replay before traffic to prevent erased-data resurrection; the independent Object-Lock WORM bucket (`xfeat-audit-worm`) is never restored and is read live for the replay. Impact: do not repeat "log backup optional" as XFeat guidance; preserve ledger replay as a hard precondition (`XF-9`/`XF-14`/`XF-60`).
- **D9 — Kafka production durability requirements vs development configuration.** Upstream requires one partition per topic and recommends pre-created topics with replication factor >= 3, `min.insync.replicas > 1`, `unclean.leader.election.enable=false`, and `LogAppendTime`; auto-created topics are replication factor 1. XFeat `deploy/xtdb/config.yaml` uses `autoCreateTopic: true` with single-broker Kafka `4.4.0`; production durability/topic settings remain `XF-60`. Impact: keep the dev config dev-only and never cite it as production-ready.
- **D10 — Clojure configuration cookbook is stale (last updated v2.1).** Upstream `ops/config/clojure.md` still shows the old single-topic Kafka shape and nested cache layout. XFeat is Rust/JVM-server based with YAML configuration and no embedded Clojure node. Impact: exclude the cookbook from recommendations; if Clojure interop is needed, derive configuration from the current 2.2.1 schema and validate on the pinned image.
- **D11 — ADBC docs contradict each other on uncommitted transaction visibility (out of XFeat scope).** `adbc/reference.md` says reads do not see pending DML before `COMMIT`; `adbc/guides/prepared-statements-and-transactions.md` says they do and prints different counts; the guide also notes missing Flight SQL transaction advertisement in builds before 2026-05 and recommends nightly/main. ADBC/Flight SQL is not used in XFeat v0.1; Plan B2a is not activated. Impact: do not include ADBC transaction recipes in XFeat guidance; spike and measure on the pinned 2.2.1 image if ever considered.

## Why ADBC and Flight SQL are not used

From `docs/reference/xtdb-upstream-deltas.md`, `docs/reference/sources.md`, and provenance issue #103:

- **Plan B2a is a fallback, not the selected path.** It exists only if the pgwire/`tokio-postgres` transport fails (`docs/planning/roadmap.md`). XF-2 proved pgwire works with zero protocol errors, parameter binding as text with explicit casts, JSON kept in `VARCHAR`, and dynamic `ATTACH DATABASE`; XF-14 records B2a not activated.
- **XFeat operations are transactional DML/temporal SQL, not Arrow bulk analytics.** `ASSERT`/CAS/idempotency, `ERASE`/compaction confirmation, `xt.txs` ordering, two-step Projector watermarks, and tenant attach/detach were verified over pgwire (`XF-2`/`XF-3`/`XF-4`/`XF-9`/`XF-17`). XFeat also forbids cross-database application queries and depends on the pgwire validator/router.
- **ADBC in Rust is heavier and less verified here.** The upstream documented Rust stack uses the native `adbc-driver-flightsql` shim with coupled exact pins (`references/drivers.md`), and Flight SQL transaction support has the upstream version caveat in D11 and has not been verified against XFeat's pinned 2.2.1 image. The dev config exposes the Flight SQL listener on port 3000, but it is unused.
- **Re-evaluation condition:** only if Plan B2a is activated by a transport failure, or for post-v1.0 analytical exports (`docs/reference/sources.md`, where analytical exports remain open and `XF-43`/`XF-60`/`XF-30` own related production work).

## 2.2.2 and later trap list

Do not use these on XFeat's pinned 2.2.1 without a new spike and upgrade decision:

- `pg_catalog`-qualified cast targets (`x::pg_catalog.int8`) and `OPERATOR(pg_catalog.op)` syntax; PostgreSQL operator spellings `~~`, `!~~`, `~~*`, `!~~*`; `COLLATE` syntax, including `default` and `pg_catalog.` collation prefixes.
- `OID` columns in `pg_catalog`, `::regtype`/`::regnamespace`/`::regclass`, `pg_get_constraintdef`, `pg_get_statisticsobjdef_columns`, `pg_partition_ancestors`, `pg_relation_is_publishable`, and pg_catalog stubs (2.2.2+).
- 2.2.2 outer-join semantics (no matching on `NULL` join keys) and 2.2.2 XTQL `left-join` nil behavior; 2.2.1 can pair `NULL` keys.
- 2.2.2 `UNNEST`, series, and scalar-function-in-FROM column naming from an alias without a column list; earlier versions generate `_column_N`.
- Row comparisons `(a, b) = (x, y)`/`ROW(...)`; `STRING_AGG` support and its reserved-word treatment; `ARRAY_TO_STRING`; URI normal form, URI `_id`, and pgwire `uri` type (URI `_id` fails `Invalid ID type` on 2.2.1 and URIs compare as written).
- 2.2.2 compactor recency-branched historical file format; on 2.2.1 it is only available via `XTDB_COMPACTOR_221_OPT_IN=true` with a two-roll procedure (compactor off across all writers, then on with the flag), and XFeat does not enable it.
- `XTDB_COMPACTOR_221_OPT_IN`, any storage-format change beyond the verified 2.2.1 default, and any future 2.3+ feature (the snapshot contains no 2.3.0 material).
- Any upstream configuration or behavior, such as `storage: !S3` shorthand, that has not been validated against `deploy/xtdb/config.yaml` and the pinned image.

## Requires verification register

These remain open or conditional; never present them as proven:

- Permanent `DETACH DATABASE` while dormant (`XTDB_SKIP_DBS` recovery path) — not exercised by XF-4; storage/erase decision owned by `XF-43`/`XF-9`.
- Teardown-complete probe (`partitions: 2` validation error) and async `DETACH` semantics — re-verify on every XTDB upgrade; owned by `XF-43`/`XF-9`.
- Production pgwire TLS/mTLS, router credentials, and deployment authentication (dev config has no `authn` block) — `XF-17`/`XF-60`, `docs/reference/sources.md`.
- Production `/healthz/ready`, failover, and composite readiness on team Kafka/S3 — `XF-18`/`XF-30`/`XF-60`; `/healthz/ready` did not return on an empty primary Kafka database.
- `ERASE` GC-retention boundary and physical purge SLA; concrete GC or prefix-cleanup step — `XF-43`/`XF-9`.
- Production Kafka durability: pre-created topics, replication factor >= 3, `min.insync.replicas > 1`, `LogAppendTime`, retention sizing, persistent log directory, and production manifests — `XF-60`; dev `autoCreateTopic: true` is not production-ready.
- Production purge orchestrator with signed roles, shared `diskCache` wipe/restart or per-organization cache isolation, and deletion of XTDB prefixes/topics only after confirmed teardown — `XF-43`/`XF-60`.
- WORM IAM restrictions (deny retention/legal-hold/delete-version/bypass to the application writer), deployment readiness Object Lock check, and legal/privacy retention sign-off — `XF-17`/`XF-43`/`XF-60`; ledger/audit fields are potentially pseudonymous personal data, never "0 PII".
- Restore automation, signed role usage, `finalize_erased_user_if_orphaned`, and measured profile RPO/RTO restore drills — `XF-43`/`XF-60`.
- `XTDB_SKIP_DBS` on the team Kafka/S3 profile and its interaction with purge/restore — `XF-9`/`XF-43`/`XF-60`; verified only on a local-log secondary.
- `xt.txs.system_time` uniqueness and the `domain_events` join correlation — verified on 2.2.1 under XF-4 concurrency; re-verify on XTDB upgrades and fail closed on ambiguity.
- Concurrent `dag_versions` CAS throughput on the team Kafka/S3 profile with production block settings — `XF-30`/`XF-61`; measured on `!Local`.
- Interactive `BEGIN READ WRITE` + `ASSERT` via Rust `arrow-flight`, and analytical exports via `arrow-flight` — not activated/post-v1.0 (`docs/reference/sources.md`).
- Production key/secret handling, OIDC for XFeat application auth, and any 2.2.2+ feature — out of the current pin.

## Local evidence index

- Architecture and contracts: `docs/architecture/data-and-storage.md`, `docs/architecture/security.md`, `docs/architecture/privacy-and-erasure.md`, `docs/architecture/api-contracts.md`, `docs/adr/0001-xtdb-postgres-ssot.md`, `docs/adr/0002-xtdb-isolation-modes-and-worm-audit.md`, `docs/reference/review-r7.md`, `docs/reference/review-controls.md`, `docs/reference/sources.md`, `docs/domain-model.md`, `docs/reference/database/xtdb-schema.sql`, `docs/process/dr-runbook.md`.
- Spikes: `docs/spikes/XF-2.md`, `XF-3.md`, `XF-4.md`, `XF-9.md`, `XF-14.md`, `XF-17.md`, `XF-18.md` (also `XF-1.md`, `XF-8.md` for context).
- Code and configuration: `crates/xfeat-xtdb/src/client.rs`, `attach.rs`, `router.rs`, `pgwire_router.rs`, `repository.rs`; `crates/xfeat-test-support/tests/fixtures/`; `deploy/xtdb/config.yaml`; `deploy/docker-compose.dev.yml`; `crates/xfeat-test-support/tests/fixtures/xtdb-xf9.yaml`; `crates/xfeat-system-tests/tests/fixtures/xtdb-local-fast-indexer.yaml`.
- Upstream snapshot: [`115c2c2d76b6bda3200ae979e1be377e5be6c432`](https://github.com/xtdb/xtdb/tree/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs); full local register: `docs/reference/xtdb-upstream-deltas.md` (provenance: issue #103).
