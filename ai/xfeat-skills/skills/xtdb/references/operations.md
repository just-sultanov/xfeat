# XTDB operations and configuration

Operations reference for XTDB 2.x, summarized from the upstream documentation snapshot at commit [`115c2c2d76b6bda3200ae979e1be377e5be6c432`](https://github.com/xtdb/xtdb/tree/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs). Pages in that snapshot include v2.2.2 changelog entries and contain no v2.3.0 material; check the deployed version before applying a gated option. Items are marked `v2.1+`, `v2.2+`, `v2.2.1`, or `v2.2.2+`. For XFeat discrepancies with this snapshot, see `docs/reference/xtdb-upstream-deltas.md`.

## Contents

- [Configuration format and defaults](#configuration-format-and-defaults)
- [Ports and CLI](#ports-and-cli)
- [Transaction log](#transaction-log)
- [Storage and caches](#storage-and-caches)
- [Authentication and authorization](#authentication-and-authorization)
- [Monitoring, health, maintenance, and tracing](#monitoring-health-maintenance-and-tracing)
- [Troubleshooting and recovery](#troubleshooting-and-recovery)
- [Backup and restore](#backup-and-restore)
- [External sources](#external-sources)
- [Cloud deployment notes](#cloud-deployment-notes)
- [Version notes](#version-notes)
- [Upstream links](#upstream-links)

## Configuration format and defaults

- Nodes take YAML configuration. Every key has a default and any top-level section may be omitted. The defaults are in-memory log `!InMemory` and in-memory storage `!InMemory`; they are transient.
- `!Env VAR` references an environment variable on documented string/location keys. Do not commit literal secrets; prefer `!Env` or a remote.
- Clojure in-process nodes take EDN configuration, but the upstream EDN cookbook is marked last updated v2.1 and is stale for 2.2 Kafka and cache layout; derive EDN from the current schema and validate on the pinned image.
- Top-level keys include `log`, `storage`, `memoryCache`, `diskCache`, `remotes` (v2.2+; replaces deprecated-but-honored `logClusters`), `readOnlyDatabases`, `skipDbs`, `server`, `flightSql`, `compactor`, `indexer`, `garbageCollector`, `authn`, `healthz`, `tracer`, `modules`, and `databases` (ingest-only nodes). Node identity and default timezone are also configurable; node ID defaults to `!Env XTDB_NODE_ID` or a short random string and appears in metrics and crash logs; default timezone defaults to UTC.
- **Caches.** `memoryCache` defaults to a `maxSizeRatio` of 0.5 of the JVM maximum direct memory; `maxSizeBytes` overrides the ratio. `diskCache` is disabled unless `path` is set and is required with a remote object store: `diskCache: {path: ..., maxSizeBytes: ..., maxSizeRatio: 0.75}`. Each node needs its own `diskCache.path`. On 2.2.1 size `memoryCache` smaller than `diskCache`, because a held memory-cache file prevents its disk-cache copy from being evicted and can push the disk cache past its limit.
- **Read-only and dormant switches.** `readOnlyDatabases: true` runs every database read-only (default false). `skipDbs` (default from `XTDB_SKIP_DBS` split by comma) preserves database configuration in the block catalog but starts no processing; dormant databases are excluded from the active database list, queries, information schema, and health checks. `readOnlyPort` on the `server` block rejects all attempted DML/DDL regardless of permissions.
- **Ingest-only nodes (v2.2+).** Run with CLI `ingest -f <file>`; they run external sources only and expose no query surface. They join each configured database's leader election and run its external source when elected leader. They accept `databases:` keyed by database name (each with `log`, `storage`, `externalSource`), plus `memoryCache`, `indexer`, `healthz`, node ID, and `diskCache` when any database uses remote storage. `xtdb` is reserved for the primary database and cannot appear under `databases:`.

## Ports and CLI

- **Postgres wire-compatible server**:

  ```yaml
  server:
    host: localhost # '*' accepts all interfaces
    port: 0 # 0 = pick a free port; -1 = do not start; Docker images default 5432
    readOnlyPort: -1 # -1 = disabled; 0 = pick a free port; rejects all DML/DDL
  ```

  Doc prose mentions a default `localhost:5432` server, while field docs say `port: 0` and Docker images default it to 5432. Set the port explicitly.

- **Flight SQL / ADBC server**:

  ```yaml
  flightSql:
    host: 127.0.0.1 # Docker images set '*'
    port: 0 # Docker images default 3000; -1 disables
    transactionIdleTimeout: PT30M
    preparedStatementIdleTimeout: PT30M
    sessionIdleTimeout: PT30M
    sessionUnclaimedTimeout: PT1M
  ```

  Session/transaction/prepared-statement idle timers roll back or close handles. A call presenting a closed session cookie fails with `NOT_FOUND`. The Flight SQL listener does not serve TLS.

- **Health server**:

  ```yaml
  healthz:
    port: 8080 # 0 = available port at startup; Docker images and charts set 8080
  ```

  It serves health routes, `/metrics`, and the maintenance endpoint, and is started only when a `healthz` block is present.

- **Indexer, compactor, garbage collector**:

  ```yaml
  indexer:
    enabled: true # false disables indexing on the primary database; synchronous submits hang, use ASYNC
    logLimit: 64
    pageLimit: 1024
    rowsPerBlock: 102400
    flushDuration: PT15M # default since v2.2 (was PT4H)
    skipTxs: [] # applies to all databases on the node
  compactor:
    threads: 4 # default roughly half the cores; 0 disables; !Env XTDB_COMPACTOR_THREADS
  garbageCollector:
    enabled: true # default since v2.2 (was false)
    blocksToKeep: 10
    garbageLifetime: PT24H
  ```

  The docs show the compactor formula literally as `min(availableProcessors / 2, 1)`, which looks like a typo for half the cores. Garbage collection runs on each database's indexing leader at block boundaries and reclaims object-store files superseded by compaction. Blocks flush at `rowsPerBlock` or at `flushDuration` (15 minutes even on quiet databases in v2.2), bounding the unindexed log tail and Postgres replication-slot retention.

- **CLI commands** (v2.1 moved flags to top-level commands; all accept `--help`):
  - `node` (default, may be omitted): `-f <file>`/`--file <file>`.
  - `playground`: `-p <port>`/`--port <port>` (default 5432); `--flight-sql-port <port>` (v2.2.1+, default 3000). In-memory server that accepts any database name and creates databases on demand; serves pgwire and Flight SQL on every interface; Flight SQL selects the database with the `x-xtdb-database` header or session `catalog`.
  - `compactor -f <file>`: compactor-only node.
  - `ingest -f <file>` (v2.2+): ingest-only node.
  - `reset-compactor <db-name> [--dry-run]`: resets compaction to L0 and deletes L1+ files. Spin down all XTDB nodes, run the one-shot task, then restart; may also start a compactor-only node to help re-compaction. Only full reset to L0 is supported.
  - `export-snapshot <db-name> -f <file>`: exports a snapshot of object-store state into a sibling directory in the same object store (location is logged); then start another node against that storage directory with a new log and bumped log `epoch`.
  - `read-arrow-file <file>`, `read-arrow-stream-file <file>`: read Arrow IPC files and emit EDN.
  - `hash-password [--argon2id | --bcrypt] 'password'`: pre-hash `!UserList` passwords; reads stdin if the argument is omitted; Argon2id is the default.

## Transaction log

- **Implementations.** Single-node logs live in core: `!InMemory` (default) and `!Local {path: ...}` (persistent filesystem log, `path` required and `!Env` allowed). Multi-node logs use Kafka via the `com.xtdb/xtdb-kafka` module. In-memory log gained `replayBufferSize` (default 4096) in v2.2.1; catch-up and leadership change can only read back that far.
- **Two logs per database (v2.2).** Each database has a source log (client writes) and a replica log (the indexing leader's resolved output). Only the elected leader consumes the source log and writes the replica log; followers apply resolved transactions. In-memory and local logs are single-node and unaffected.
- **Epochs.** A monotonically increasing integer identifies a log generation; default 0. Configure `epoch` inside the log block; all nodes in a cluster must start with the identical epoch. Epochs move forward only. In v2.2, a node configured with an epoch below storage's already-indexed epoch refuses to start; recover by restoring matching storage or moving forward to a higher epoch. Bumping the epoch discards previous log continuity and makes recovery of unindexed transactions nearly impossible: stop all nodes, update every node config with the higher epoch, optionally prepare a clean log backend (new Kafka topic or cleared local directory), and restart all nodes together.
- **Kafka configuration.**

  ```yaml
  remotes:
    kafkaCluster: !Kafka
      bootstrapServers: "localhost:9092" # required, !Env allowed
      # propertiesFile: "kafka.properties"
      # propertiesMap: {...}
  log: !Kafka
    cluster: kafkaCluster # required remote alias for the source log
    topic: "xtdb-log" # required source topic
    # replicaCluster: kafkaCluster      # optional v2.2+; defaults to source cluster
    # replicaTopic: "xtdb-log-replica"  # optional v2.2+; defaults to "${topic}-replica"
    # autoCreateTopic: true             # applies to both topics
    # epoch: 0
  ```

- **Kafka topic requirements.** Two topics per database. If topics are pre-created, XTDB verifies only the partition count and refuses to start unless it is exactly 1; it applies other settings only when it creates a topic (`autoCreateTopic: true`). Auto-created topics use replication factor 1 and are unreplicated, so create production topics yourself:
  - exactly 1 partition (strict total order);
  - replication factor at least 3;
  - `min.insync.replicas` greater than 1 (`acks=all` then covers more than the leader);
  - `unclean.leader.election.enable=false`;
  - `message.timestamp.type=LogAppendTime`;
  - `cleanup.policy=delete` (XTDB never reads compacted messages);
  - `retention.ms`/`retention.bytes` sized so unindexed messages survive backup/flush windows (default 1 day suits most; one week is a cautious option);
  - `max.message.bytes` large enough for the largest client transaction; oversized replica-log messages are offloaded to object storage in v2.2+.
  - ACLs: `Describe`, `Read`, and `Write` on both source and replica topics.
- **Client properties.** XTDB sets idempotent producer, `acks=all`, `read_committed`, and `auto.offset.reset=none`; consumers assign partitions directly and commit no broker offsets. `propertiesMap`/`propertiesFile` override settings, but `acks=all` is applied last and logged as disregarded if overridden, because an early ack could let two leaders diverge. Overriding consumer/producer properties can break leader election.
- **Leader election and fencing (v2.2).** Leadership is decided by appending a no-op claim at a higher term to the replica topic; a node wins when no record at or above its term precedes it. Fencing uses the same term order: a leader acknowledges writes only after reading them back at its term with no higher term ahead; an old leader stands down on seeing a higher term. Terms come from the replica topic, so no coordinator or reset is needed. Deployments sharing a Kafka cluster are isolated by topic names only; give each its own source/replica topics and optionally ACLs.
- **Oversized replica messages (v2.2+).** Resolved output larger than the topic limit is stored in object storage and referenced from the replica log. Offloaded payloads share the `blocksToKeep` horizon; a follower lagging more than that many blocks may fail to fetch, stop consuming, and report the database unhealthy until restarted. Upgrade all nodes before a large message can occur: pre-v2.2 nodes skip unknown references and silently miss the transaction. Source-log oversized transactions are rejected at submission, not offloaded.
- **Kafka durability and backups.** Data-loss controls are replication factor, `min.insync.replicas`, and `retention.ms`/`retention.bytes`; all are operator-owned. Back up storage before the log, only after a successful flush. MirrorMaker or Confluent Replicator can provide continuous replication for geo-redundancy and low RPO, but replication is not backup. Application-level replay from upstream event logs is another recovery option.
- **Pre-2.2 `logClusters` and removed keys.** `logClusters` is deprecated but honored and merged into `remotes`. Removed in v2.2: `groupId` (cluster), `termEpoch` (log), and `pollDuration` (cluster); unrecognized keys fail config parsing.

## Storage and caches

- **Implementations:** `!InMemory` (default, transient), `!Local {path: ...}` (persistent local directory plus cache), and `!Remote` (cloud object store plus local disk cache and memory cache). v2.1 extracted `memoryCache` and `diskCache` to top level; migrate old keys (`maxCacheEntries`, `maxCacheBytes`, `maxDiskCachePercentage`, `maxDiskCacheBytes`, `localDiskCache`).
- **Remote storage shape:**

  ```yaml
  storage: !Remote
    objectStore: !S3
      bucket: my-bucket # required
      prefix: my-prefix # optional
      remote: my-s3-remote # v2.2+ explicit credential remote (inline credentials deprecated)
      endpoint: ...
      region: ...
  diskCache:
    path: /var/lib/xtdb/remote-cache
    # maxSizeRatio: 0.75
  memoryCache:
    maxSizeRatio: 0.5
  ```

- **Disk cache semantics (v2.2.1).** Entries hold copies of objects read from or written to the object store. On 2.2.1 the cache keys by object-store location (bucket/container, prefix, storage root), so same-store databases share entries and different stores never collide; earlier versions keyed by database name, and old entries are not reused after upgrade (the cache starts cold once). Evict least-recently-used entries only under space pressure. Detaching a database does not remove cached files, and a restart keeps the cache directory. If you reset a store in place and reuse the same location for a new database, clear the cache directory or use a new prefix. Each node requires its own cache path. Do not delete live cache files under a running node when other databases share the cache; wipe and restart or isolate caches per database or tenant.
- **Cloud object stores:**
  - AWS: `!S3` with required `bucket`; optional `prefix`, `remote` (v2.2+ `!S3` credential remote with `accessKey`/`secretKey`; inline `credentials` deprecated because keys can serialize onto the source log), `endpoint`, in-process `S3Configurator`. Uses the AWS SDK default credential chain. Set `AWS_S3_FORCE_PATH_STYLE=true` for S3-compatible path-style endpoints.
  - Azure: `!Azure` with at least one of `storageAccount` or `storageAccountEndpoint`, required `container`, optional `prefix` and `userManagedIdentityClientId`. Default `DefaultAzureCredential`; v2.2+ `!AzureBlob` remote can supply `storageAccountKey` or `connectionString` via `remote:`.
  - Google Cloud: `!GoogleCloud` with required `projectId` and `bucket`, optional `prefix`; uses Google Application Default Credentials.

## Authentication and authorization

- **Providers (`authn` top level):**
  - `!SingleRootUser` (v2.2+, default): single user `xtdb`. Password resolution order is explicit `password`, then `XTDB_PASSWORD`, then none. No password means connections run under `TRUST`; a configured password requires `PASSWORD` auth as `xtdb` and rejects other usernames. Rules are not used.
  - `!UserList` (v2.2+): fixed user map of `!Argon2id` (recommended) or `!BCrypt` hashes, read at startup; no runtime user API. Users appear in read-only `pg_user` with `passwd` redacted; `usesuper=true` only for a user named `xtdb`. If `rules` is omitted, every connection requires a password.
  - `!OpenIdConnect`: `issuerUrl` (required, `!Env` allowed, OIDC Discovery base), `clientId`, `clientSecret` (confidential clients), and `rules`; supports provider flows for Client Credentials, Resource Owner Password Credentials, and Device Authorization Grant depending on the provider, plus token refresh. No superuser is currently defined under OIDC, so role membership cannot be managed.

Example `!UserList` block:

```yaml
authn: !UserList
  users:
    alice: !Argon2id "$argon2id$..."
    bob: !BCrypt "$2y$..."
  rules:
    - remoteAddress: 127.0.0.1
      method: TRUST
    - method: PASSWORD
```

- **Rules (`!UserList`, `!OpenIdConnect`).** Evaluated in order until the first match; if none match, the connection is rejected. If the caller address is unknown, evaluation stops at the first rule for that user that names `remoteAddress` and rejects. Parameters: optional `user`, optional `remoteAddress` (IP or CIDR; invalid CIDR fails startup), required `method` (`TRUST`, `PASSWORD`, `CLIENT_CREDENTIALS`, `DEVICE_AUTH`). With `CLIENT_CREDENTIALS`, pgwire matches rules using the supplied username and expects password `client-id:client-secret`. Flight SQL instead verifies the credentials first and matches rules against the provider-reported user, such as a Keycloak service-account ID. `DEVICE_AUTH` uses a verification URL and user code. `TRUST` takes the username at its word.
- **In-process connections (v2.2.1+).** `node.connect()` applies no authentication rules, has no user (`writes carry no user in audit`), and cannot run superuser-only statements such as `GRANT`. To run as a principal, call `node.authMethodFor(user, remoteAddress)` to see the rule outcome, then obtain a principal with `node.authenticateTrusted(user)`, `node.authenticateWithPassword(user, password)`, or `node.authenticateWithClientCredentials(clientId, clientSecret)`. For `DEVICE_AUTH`, call `val auth = node.startDeviceAuth(user)`, present `auth.url`, then call `val principal = auth.await()`. Pass the returned principal to `node.connect("xtdb", principal)`. The `authenticate*` helpers do not apply rules themselves; `authenticateTrusted` checks nothing and can vouch any user including superuser, so consult `authMethodFor` when rules should decide.
- **Authorization (v2.2+).** `GRANT <role> TO <user>` and `REVOKE <role> FROM <user>` are standard SQL; role and user names are SQL identifiers (quote OIDC subjects with delimited identifiers). Roles are created on demand, and both statements are idempotent. Only a superuser may grant or revoke, and only on the primary `xtdb` database; both are rejected elsewhere. Membership appears in `pg_roles` and `pg_auth_members`, and is stored in `xt.role_membership` as ordinary bitemporal rows writable only by `GRANT`/`REVOKE` (direct DML rejected; `REVOKE` closes system time rather than deleting, so membership history is queryable with temporal clauses). The superuser convention is username `xtdb` in `!SingleRootUser`/`!UserList`; OIDC currently has none. Upstream docs do not spell out object-privilege limits; verify on the deployed image and do not assume role membership restricts table or cross-database access.

## Monitoring, health, maintenance, and tracing

- **Health routes** (on `healthz.port`):
  - `/healthz/started`: startup complete and caught up on indexing for critical databases; a transaction submitted but not yet indexed by the leader does not hold it back. Use for startup probes with a generous initial timeout.
  - `/healthz/alive`: liveness; returns 503 if any critical database stopped ingesting due to an error or is more than five blocks behind the latest block in its object store. Problems on non-critical databases are logged, counted in the `X-XTDB-Databases-Unhealthy` header, and do not fail the check.
  - `/healthz/ready`: readiness.
  - `/healthz/started` and `/healthz/alive` consider only critical databases: the primary `xtdb` plus any secondary attached with `critical: true` (v2.2+, default false for secondaries).
  - `/metrics`: Prometheus metrics with per-database `db=` labels (v2.2+). Cloud modules can also ship metrics.
- **Maintenance endpoint:** `POST /system/finish-block` on the health port triggers a block boundary, useful after large imports or migrations; it returns 200 on success.
- **Tracing:**

  ```yaml
  tracer:
    enabled: true
    endpoint: "http://localhost:4318/v1/traces" # OTLP HTTP
    # serviceName: "xtdb"
    # queryTracing: true
    # transactionTracing: true
  ```

  Disabled by default; sends OpenTelemetry traces over OTLP HTTP (Grafana Tempo, Jaeger, etc.), including `xtdb.query` spans. Cloud metrics modules include `!CloudWatch` (AWS SDK default credentials need write permission to a preconfigured namespace) and `!AzureMonitor` with `connectionString`.

- **Logging:** `XTDB_LOGGING_LEVEL` sets all XTDB components; per-component variables include `XTDB_LOGGING_LEVEL_COMPACTOR`, `XTDB_LOGGING_LEVEL_INDEXER`, and `XTDB_LOGGING_LEVEL_PGWIRE`. Levels: `TRACE`, `DEBUG`, `INFO` (default), `WARN`, `ERROR`. `XTDB_LOG_FORMAT=json` emits structured JSON. Custom Log4j2 configuration mounts a file and sets `JDK_JAVA_OPTIONS='-Dlog4j2.configurationFile=/config/log4j2.xml'`.
- **Dashboards:** sample Grafana JSON dashboards in the upstream `monitoring/public-dashboards/` cover cluster monitoring and node debugging; Prometheus scrapes the health port `/metrics`.

## Troubleshooting and recovery

- **"Ingestion stopped."** A non-deterministic error during indexing (for example leader loss of log or object-store connectivity) stops transaction processing to prevent divergence. Deterministic transaction errors (syntax, division by zero) are rolled back and the leader continues; other nodes observe the same result. Restarting the node often resolves temporary issues and another node takes over leadership; rare XTDB bugs can cause a restart loop and upload a crash log to object storage (location logged). Collect logs and contact XTDB support (enterprise) or the public forum/GitHub issues.
- **Skipping transactions (`XTDB_SKIP_TXS` / `indexer.skipTxs`).** Applies to all databases on the node; must be applied atomically: stop all nodes, confirm the bad transaction ID from logs on all nodes, set the env variable or config on every node, restart all nodes. Remove the variable after the log reports it is safe following the next block (roll it out green/blue).
- **Skipping databases (`XTDB_SKIP_DBS` / `skipDbs`, v2.2+).** On startup XTDB attaches every secondary database found in the primary database's block catalog; if one database's log is deleted or unavailable, startup fails even when others are healthy. Set `XTDB_SKIP_DBS="db1,db2"` (or `skipDbs` list) atomically on every node to start with those databases dormant: config stays in the block catalog, no processing starts, queries/information schema/health ignore them, and they do not affect health. Recover by fixing the log (for example restoring or recreating a Kafka topic), removing the variable, and restarting. Upstream documents permanent removal by running `DETACH DATABASE <name>` while dormant; verify that branch on your version before relying on it.
- **Out-of-sync log with intact storage.** Examples include a deleted, rotated, or truncated log topic. Exit messages quote a mismatched `(epoch, offset)` or an empty log against the last processed offset. Previously indexed data stays queryable up to the last processed transaction; unindexed recent submissions are lost unless backed up. Recover via epoch bump: shut down all nodes, read the current epoch from the startup error (usually 0), choose a strictly higher epoch, optionally prepare a clean log (new topic or cleared directory), update every node config, restart all nodes together, then optionally replay lost transactions. New epochs do not delete existing storage files; restoring a storage backup matching the older log is the alternative.
- **Kafka replica follow failure.** If a follower lags beyond the `blocksToKeep` horizon of offloaded oversized messages, it stops consuming and reports unhealthy until restarted; raise `blocksToKeep` if followers routinely lag that far.

## Backup and restore

- **Stateful components.** The log is an append-only totally ordered record of all submitted transactions and internal messages; losing entries not yet indexed into storage loses data. Storage holds immutable append-only files (block snapshots) aligned with log offsets, suited to full/incremental backups. Compute nodes hold only transient caches.
- **Ordering.** Back up storage first, then the log, only after a successful flush; keep the gap between storage and log backups shorter than log retention so messages do not expire before capture. Backing up the log lowers RPO and preserves epoch continuity; restoring an old log without matching storage can force an epoch reset and lose recent transactions. Never treat continuous replication as a backup.
- **What to include.** For object stores, capture the entire bucket/prefix or use provider snapshot/versioning, ensure all files for the latest indexed block are included, and exclude in-progress files (only finalized files are valid for recovery). Enable versioning, soft delete/retention, replication, and scoped IAM; watch lifecycle policies. Storage backup is the essential artifact; log backup is optional. There is no general XTDB backup command, only `export-snapshot` for exporting an object-store snapshot into a sibling object-store location.
- **Restore order.** Restore storage to the chosen point, restore the matching log (or bump the epoch for a new log generation), start nodes, and verify queries. The upstream guide says storage is primary and a mismatched log requires an epoch bump or storage restore; follow any deployment-specific runbook (XFeat adds a mandatory external Erasure Ledger replay before traffic).

## External sources

- **Model.** A secondary database can be backed by an external source that subscribes to an upstream feed and writes what it reads as XTDB transactions. Such a database is a read-only mirror (rejects pgwire/Flight SQL writes) with its own log and object store configured in `ATTACH DATABASE ... externalSource:`. Sources are Postgres (logical replication) and Kafka Connect; either can run on an ingest-only node (v2.2+).
- **Kafka Connect source.** Upstream topic must have a single partition (only partition 0 is consumed). Attach config uses `externalSource: !KafkaConnect` with a `!Kafka` remote alias in `remotes:`, `topic`, `connectConfig`, and `indexer: !Docs {table: schema.table}` (unqualified goes to `public`; table part cannot contain a dot). `connectConfig` accepts only documented keys: required `key.converter` and `value.converter` fully qualified classes, `value.converter.<option>`, `transforms` and `transforms.<alias>.{type,option,predicate,negate}`, and `predicates`/`predicates.<alias>.*`. Converters, transforms, and predicates run inside the XTDB JVM with no plugin isolation; bundled classes include `StringConverter`, `JsonConverter`, `AvroConverter`, and connectors from Kafka Connect 4.4.0. There is no error tolerance or dead-letter queue: a failing record halts the source. The `!Docs` indexer derives `_id` from the record key (overwriting `_id` in the value; single-field struct keys unwrap; missing/multi-field/binary keys halt), treats null values (tombstones) as deletes, accepts top-level structs or maps, and maps Kafka timestamps to system time.
- **Postgres source.** Requires PostgreSQL 17+, a role with `LOGIN`, `REPLICATION`, `CONNECT` on the database, `USAGE` on schemas, and `SELECT` on published tables; `wal_level=logical`; a publication; and `REPLICA IDENTITY FULL` on tables with large/TOASTable columns. Attach with `externalSource: !Postgres {remote, publicationName, slotName, indexer: !DirectMirror {}}`; the `!Postgres` remote lives in `remotes:`. XTDB creates and manages the replication slot and performs an initial snapshot followed by streaming. Rows need `_id`; `_valid_from`/`_valid_to` must be `TIMESTAMPTZ` and `_valid_to` requires `_valid_from`. Snapshot rows use XTDB system time; streamed rows use the Postgres commit timestamp. `ignoreTables` (v2.2.1+) skips exact `schema.table` matches; changing it requires detach and re-attach with the same log/storage/slot/publication, and ignored changes are not backfilled when un-ignored. Adding non-empty tables to a publication after the initial snapshot is currently unsupported. For HA, PostgreSQL 17 slot synchronization requires `sync_replication_slots=on` and `hot_standby_feedback=on` on the standby and `synchronized_standby_slots` on the primary; point the remote at an address that follows the primary. XTDB confirms the slot only up to the last durable block, so size `max_slot_wal_keep_size` for peak WAL rate over `flushDuration` plus headroom; exceeding it invalidates the slot (`wal_status=lost`) and requires dropping and re-attaching the database for a fresh snapshot. Do not manually advance the slot with `pg_replication_slot_advance`, and do not recreate a missing slot under the same name (it starts at the current position and creates a gap). A failed/incomplete snapshot requires detach, drop slot and publication, clear log and object store, and full re-attach. A halted source from a missing `REPLICA IDENTITY FULL` does not resume automatically after altering the table; reset it.

## Cloud deployment notes

- Upstream cloud guides provide Terraform modules (`github.com/xtdb/xtdb//<aws|azure|google-cloud>/terraform`) and Helm charts at `oci://ghcr.io/xtdb/helm-xtdb-aws`, `...-azure`, and `...-google-cloud`. Charts deploy a ConfigMap, a StatefulSet, and a service, and support workload identity through a `xtdb-service-account` Kubernetes service account.
- Image defaults: the `xtdb-aws` image expects S3 storage and Kafka log; Cloud images and charts expose `KAFKA_BOOTSTRAP_SERVERS`, `XTDB_LOG_TOPIC`, `XTDB_REPLICA_LOG_TOPIC` (v2.2+; default `xtdb-log-replica`; override when changing the source topic), bucket/container/account variables, node ID, and local disk cache path. Helm topic values include `kafkaLogTopic` and `kafkaReplicaLogTopic`; both auto-create on startup. `kafkaTransactionalIdPrefix` is gone. Cloud docs examples use chart version `2.0.0-snapshot` as a placeholder, not evidence of the current chart version.
- Demo Bitnami Kafka installs in the guides are unauthenticated and not production-ready; use a robust Kafka, pre-create topics, and configure XTDB ACLs/settings. Cloud storage IAM needs get/put/delete/list and multipart permissions on the bucket; prefer managed identities and restrict scope.
- Cloud documentation quirks: Helm prose conflicts about LoadBalancer vs ClusterIP service type, and some guide copy/paste mentions other clouds. Follow the actual cloud commands and port-forward the health port for probes.

## Version notes

- **v2.1:** multi-database `ATTACH`/`DETACH`; top-level `memoryCache`/`diskCache`; CLI moved to top-level commands (`node`, `playground`, `compactor`, ...); `reset-compactor` and `export-snapshot`; `!OpenIdConnect` was already available.
- **v2.2:** `remotes` replaces `logClusters`; single-writer leader/follower model with two Kafka topics per database; removes `groupId`, `termEpoch`, `pollDuration`; `!SingleRootUser`/`!UserList` and `GRANT`/`REVOKE`; `ingest` CLI and ingest-only nodes; `XTDB_SKIP_DBS`/`skipDbs`; async `DETACH`; `mode: 'read-only'`; `critical: true`; GC enabled by default; `flushDuration` defaults to `PT15M`; per-database Prometheus `db=` tags; earlier-epoch log rejected at startup; oversized replica-log offload; explicit credential remotes for S3/Azure and deprecated inline S3 credentials.
- **v2.2.1:** compactor opt-in `XTDB_COMPACTOR_221_OPT_IN=true` for the 2.2.2 historical format (requires two rolls: first with compactor off across all writers, then with the flag; rollback to 2.2 only if never set); `replayBufferSize` on in-memory logs; disk cache keyed by store location; memory cache smaller than disk cache; playground `--flight-sql-port`; Postgres `ignoreTables`; in-process connection auth helpers; JDK 24+ `--sun-misc-unsafe-memory-access=allow` in images.
- **v2.2.2 (present in the snapshot, not a 2.2.1 feature unless opted in above):** compactor recency-branched historical file format; see the SQL/reference files for SQL and ADBC changes. The snapshot contains no v2.3.0 material; do not assume v2.2.2 changes are released or enabled on 2.2.1.

## Upstream links

- [Node configuration](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/ops/config.md)
- [Storage](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/ops/config/storage.md)
- [Kafka log](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/ops/config/log/kafka.md)
- [Authentication](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/ops/config/authentication.md) and [Authorization](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/ops/config/authorization.md)
- [Monitoring](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/ops/config/monitoring.md)
- [Troubleshooting](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/ops/troubleshooting.md)
- [Backup and restore](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/ops/backup-and-restore/overview.md)
- [External sources](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/ops/external-sources/overview.md)
- [Clojure EDN configuration (stale v2.1)](https://github.com/xtdb/xtdb/blob/115c2c2d76b6bda3200ae979e1be377e5be6c432/docs/src/content/docs/ops/config/clojure.md)
