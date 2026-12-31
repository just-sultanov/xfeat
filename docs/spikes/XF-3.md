# XF-3 — XTDB 2.2.1 spike (part 2): concurrent `ASSERT`, `idempotency_records`, `dag_versions` CAS, `ERASE` and `AS OF`

## Question and gate

- Issue: [#3](https://github.com/just-sultanov/xfeat/issues/3) (`XF-3`).
- Gate: Block 0 start gate; `XF-2`/`XF-3`/`XF-4` run first and block Block 1.
- Owning revision-7 control: `R7-GDPR-01` (supporting verification only; primary closure remains with `XF-9`/`XF-34`/`XF-43`/`XF-52`/`XF-60`) — confirms the exact XTDB `ERASE` and compaction confirmation mechanism referenced by [privacy and erasure](../architecture/privacy-and-erasure.md).
- Upstream-delta register: [XTDB 2.2.1 upstream documentation delta register](../reference/xtdb-upstream-deltas.md) (rows D1, D2, D6, D11).
- DoD items covered here:
  - 100% deterministic outcome of 10 parallel clients executing `ASSERT NOT EXISTS (... AND expires_at > CURRENT_TIMESTAMP)` + insert on `idempotency_records`, `request_hash` mismatch (`409`) and reading the stored response after `ASSERT` conflict;
  - 20 parallel DAG edge writers with in-memory acyclicity check and CAS on `dag_versions.version` with jittered exponential retry/backoff: **≥ 50 tx/s** at **p95 ≤ 100 ms** and **0 cycles**;
  - `ERASE` on ordinary entities and on `idempotency_records`, and the verified compaction confirmation mechanism (absence in `FOR ALL SYSTEM_TIME`, block upload and compactor job completion);
  - p95 of `FOR SYSTEM_TIME AS OF` on 10,000 records **≤ 60 ms**;
  - Plan B2a/B2b decision for these semantics.

## Environment

- Check date: 2026-12-28.
- Base commit: `a721b9a` (`main` at task start; spike changes are in the same change as this record).
- Local environment: macOS 27.3.1 arm64 (Apple M4 Max), Docker `29.10.2`, Docker Compose `v5.8.1`, `mise` `2026.12.19 macos-arm64`, `fnox` `1.55.0`.
- Toolchains verified by `mise run test:integration -- -p xfeat-xtdb` / `mise run check`: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`.
- Rust dependencies pinned by `Cargo.lock`: `tokio-postgres 0.7.19`, `deadpool-postgres 0.15.0`, `tokio 1.55.1`, `uuid 1.30.0`, `chrono 0.4.46`, `serde_json 1.0.157` (no new crate dependencies were added for this spike).
- Image from `deploy/docker-compose.dev.yml` and the ephemeral spike containers:
  - XTDB `ghcr.io/xtdb/xtdb-aws:2.2.1@sha256:2d0dd1d7cf24b98651c323e6cf3d1dfc173edd1bb921e7423cfbeb3ecc3e7d9c` (reports `Starting 2.2.1 [73ec0f0]`); the local image is `arm64/linux`.
  - Apache Kafka `4.4.0` (`sha256:833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f`), SeaweedFS `4.59` (`sha256:99e4fa17c0e5e449e75faa67957a6216b4c342f9c5ab868474c25d5f028c3aef`), PostgreSQL `19` + pgvector `1.0` (`sha256:982950097fbc56a7e66f3e2a064d767c7421bd58cf879d9ea1e4be403e2bb837`).
- Historical fixture configs used by the original XF-3 spike tests (equivalent embedded payloads now live in `crates/xfeat-test-support/tests/fixtures/`):
  - `crates/xfeat-xtdb/tests/fixtures/xtdb-kafka.yaml` — in-memory primary, Kafka/S3 remotes, `rowsPerBlock: 2`, `flushDuration: PT1S`; used for concurrent `idempotency_records`, `ERASE`/compaction confirmation and the 10,000-record `AS OF` measurement because it forces block boundaries and object-store uploads within the test window;
  - `crates/xfeat-test-support/tests/fixtures/xtdb-local.yaml` — `log: !Local`, `storage: !Local` (`single-node` profile shape); used for the 20-writer `dag_versions` CAS throughput/latency measurement. `xtdb-kafka.yaml` is deliberately not used for throughput: its `rowsPerBlock: 2` forces a block boundary/upload every few rows and is not representative of transaction throughput.
- Reference DDL/YAML validation: the spike exercises `idempotency_records`, `dag_versions` and `task_dependencies` with the columns and `_id` shapes from `docs/reference/database/xtdb-schema.sql`; no reference format discrepancy was found. The `dag_versions` row shape and `ASSERT EXISTS` + `UPDATE version = version + 1` CAS from `docs/domain-model.md`/`docs/reference/database/xtdb-schema.sql` work on the pinned image.

## Reproduction

From the repository root (requires Docker; the integration tests start their own isolated container stacks and remove their containers, networks, volumes, per-test organization prefixes and test data on completion):

```bash
mise run test:integration -- -p xfeat-xtdb
mise run check
```

The migrated XF-2/XF-3/XF-4 scenarios run through the `databases`, `concurrency` and `dag_cas` integration targets in default parallel mode without `fnox`, environment exports or a dev stack. The key output excerpts below are original spike output, and current reproduction uses `mise run test:integration -- -p xfeat-xtdb`.

## Evidence

The excerpts and counts below are historical output from the original XF-3 spike run, preserved verbatim; they are not a rerun of the migrated integration tests.

### 1. Concurrent `idempotency_records` (`spike_concurrency.rs`)

`concurrent_idempotency_records_is_deterministic` attaches a fresh Kafka/S3 organization database, creates `idempotency_records`, opens 10 separate pgwire clients and releases them through a `tokio::sync::Barrier` for every round. Each client executes one transaction:

```sql
BEGIN READ WRITE;
ASSERT NOT EXISTS (
  SELECT 1 FROM idempotency_records
  WHERE _id = 'sha256:...' AND expires_at > CURRENT_TIMESTAMP
), 'idempotency conflict';
INSERT INTO idempotency_records RECORDS { ... };
COMMIT;
```

Result (`spike-run.log`):

```text
idempotency_records concurrent: rounds=10 same_hash + 10 mixed_hash, clients=10, created=22, replayed=148, idempotency_key_mismatch=50, deterministic=100%
```

- 10 same-hash rounds: exactly 1 commit and 9 `xtdb/assert-failed` conflicts per round; all 9 losers read the single winning record and replay the winner's `response_body`/`response_status` (each client proposed a distinct candidate body, so the replay proves the stored winner response was read, not a local copy).
- 10 mixed-hash rounds (5 clients hash A, 5 hash B): exactly 1 commit and 9 conflicts; the 4 losers sharing the winner's `request_hash` replay the saved response, and the 5 losers with the other hash return simulated `409 Conflict` without returning a body. Counts are deterministic (4 replays + 5 conflicts 409), independent of which hash group wins.
- 2 expired-key rounds: a pre-existing expired row allows concurrent overwrite; exactly 1 commit and 9 conflicts, and the old `response_body` is replaced.
- All rounds assert `xt.txs`/PK-level row count: exactly one `idempotency_records` row per key. Failed `ASSERT` transactions are recorded in `xt.txs` with `committed = false` and the assertion message in `error`; pgwire exposes the conflict as SQLSTATE `EP0004` with detail JSON `"code":"xtdb/assert-failed"` and the custom assertion message.

`ERASE` on `idempotency_records` was also verified in the same test: after `ERASE FROM idempotency_records WHERE _id = ...`, the record is absent from current state, `FOR ALL VALID_TIME FOR ALL SYSTEM_TIME` and `FOR SYSTEM_TIME AS OF <timestamp before ERASE>` (0 rows); re-inserting the same key with `ASSERT NOT EXISTS` succeeds, history contains only the recreated version, and the old erased body is not resurrected.

### 2. Concurrent `dag_versions` CAS (`spike_concurrency.rs`)

`concurrent_dag_versions_cas_meets_throughput_and_acyclicity` runs on the `!Local` fixture. It creates `dag_versions` (`version = 0`) and `task_dependencies`, opens 20 separate client connections, performs a warm-up (`20 writers × 5 edges` on a throwaway scope to warm the XTDB JVM and connections), then runs 20 writers × 10 planned acyclic edges = 200 edge additions against one shared `project:<project_id>` scope. Each edge addition:

1. reads `dag_versions.version` and all project edges in **one XTDB snapshot query** (`SELECT ... FROM (SELECT version FROM dag_versions ...) d LEFT JOIN task_dependencies e ON ...`), avoiding a multi-statement read transaction;
2. builds the dependency adjacency in Control Plane memory and rejects any reverse path (0 cycles);
3. commits `ASSERT EXISTS (SELECT 1 FROM dag_versions WHERE _id = ... AND version = $v)` → `INSERT INTO task_dependencies ...` → `UPDATE dag_versions SET version = version + 1 WHERE _id = ...` in one `BEGIN READ WRITE ... COMMIT` transaction;
4. on `xtdb/assert-failed`, retries with capped exponential backoff + equal jitter: `cap = min(125 ms, 25 ms × 2^(retry-1))`, delay in `[cap/2, cap]`.

Measured result (`spike-run.log`):

```text
dag_versions warmup: 20 writers x 5 edges in 2.302890833s
dag_versions CAS: committed=200 attempts=501 assert_conflicts=301 (60.08%) throughput=73.58 tx/s wall=2.718163417s attempt_p50=7.88ms attempt_p95=17.70ms attempt_p99=28.27ms edge_p50=12.03ms edge_p95=963.29ms edge_p99=1758.25ms cycles=0 final_version=200
dag_versions cycle race: pairs=10 committed=10 cycle_rejected=10 attempts=110 assert_conflicts=100 cycles=0
```

- **Throughput**: 200 committed edges / 2.718 s = **73.58 tx/s** (DoD ≥ 50 tx/s).
- **CAS transaction latency**: per-attempt p50 7.88 ms, **p95 17.70 ms**, p99 28.27 ms (DoD p95 ≤ 100 ms). “Attempt” is the transaction from `ASSERT/INSERT/UPDATE/COMMIT` send to commit/conflict response, excluding client-side retry sleep. The diagnostic logical-edge latency from an edge's first snapshot read to its eventual commit (includes retry/backoff and queueing behind 19 other writers) is also printed (`edge_p95 ≈ 963 ms`); with 20 continuously active writers and ≥ 50 committed tx/s, Little's law requires average end-to-end logical latency ≥ 20/50 = 400 ms, so the DoD 100 ms bound can only be a CAS transaction/attempt latency bound, not a per-logical-edge bound.
- **CAS conflicts**: 301 `ASSERT` conflicts / 501 attempts = **60.08%**; all 200 planned edges committed exactly once, final `dag_versions.version = 200`, duplicate check passed, final graph has **0 cycles**.
- **Cycle race**: a separate phase opens 10 node pairs and releases 20 writers simultaneously, one in each direction per pair. Exactly 10 edges commit and 10 opposite-direction attempts are rejected in memory as cycles after observing the already-committed reverse edge; final version = 10, **0 cycles**.

### 3. `ERASE`, compaction confirmation and object-store retention (`spike_concurrency.rs`)

`erase_compaction_confirmation_and_idempotency_reuse` runs on the Kafka/S3 fixture (`rowsPerBlock: 2`, `flushDuration: PT1S`). It inserts rows into `people` and `idempotency_records` containing a unique marker, waits for the insert block to land in object storage, records the pre-erase `AS OF` timestamp, then executes `ERASE` for both tables in one transaction. Result (`spike-run.log`):

```text
ERASE compaction confirmation: target_people=... target_idempotency=sha256:... erase_epoch=1798410721.838315 block_upload_epoch=1798410723.000000 compactor_jobs=528->531 jobs_available=0 wait=2.070930792s all_system_time=0
```

Verified `ERASE` behaviour:

- Immediately after the sync `ERASE` commit, the target is absent from current queries, `FOR ALL VALID_TIME FOR ALL SYSTEM_TIME`, and `FOR SYSTEM_TIME AS OF <timestamp before ERASE>`; unrelated rows remain; the `idempotency_records` entry is absent too.
- After the confirmation wait, all of those absences still hold, and the erased idempotency key can be reused (only the recreated version exists in history; old history is not resurrected).
- **Confirmed compaction confirmation mechanism on XTDB 2.2.1**: XTDB 2.2.1 exposes no public per-erasure compaction-complete API. The working combination through public surfaces is:
  1. verify absence of target `_id`s in `FOR ALL VALID_TIME FOR ALL SYSTEM_TIME` and prior `FOR SYSTEM_TIME AS OF`;
  2. wait for the database's `xtdb_block_last_upload_time_seconds{db="<organization_database>"}` metric to advance strictly beyond the erasure commit epoch (the block containing the `ERASE` has landed in object storage in this fixture; the gauge has whole-second resolution, so require strict `>` and expect to wait for the next block boundary);
  3. wait for the node-level compactor job counter `compactor_job_timer_seconds_count` to advance beyond the pre-erasure baseline and for `compactor_jobs_available` to return to `0` (no per-database label on these two metrics in 2.2.1; confirm with the database's block-upload timestamp and absence query).
     In the test run this took 2.07 s. There is no single public “erasure compacted” call; `XF-43`/`XF-9` must record the observed metrics/timestamps in the completion receipt and re-verify on XTDB upgrades.

Object-store inspection in the same test (`filer` listing of table data files) shows the compaction effect and its boundary:

```text
ERASE object-store data: table=people file=l00-rc-b00.arrow bytes=3070 contains_erased_marker=true
ERASE object-store data: table=people file=l00-rc-b03.arrow bytes=1606 contains_erased_marker=false
ERASE object-store data: table=people file=l01-rc-b00.arrow bytes=3070 contains_erased_marker=true
ERASE object-store data: table=people file=l01-rc-b03.arrow bytes=2966 contains_erased_marker=false
ERASE object-store data: table=idempotency_records file=l00-rc-b01.arrow bytes=4494 contains_erased_marker=true
ERASE object-store data: table=idempotency_records file=l01-rc-b03.arrow bytes=4198 contains_erased_marker=false
```

- The new compacted L1 output files (`l01-rc-b03.arrow` for `people` and `idempotency_records`) no longer contain the erased marker.
- **Restriction / follow-up**: superseded L0/L1 files (`l00-rc-b00.arrow`, `l01-rc-b00.arrow`, …) still physically contain the erased marker after compaction; XTDB's garbage collector reclaims superseded files only after `garbageCollector.blocksToKeep` (default `10`) and `garbageLifetime` (default `24h`). Therefore `ERASE` + compaction makes the data unqueryable (including `FOR ALL SYSTEM_TIME` and `AS OF`) and produces a clean compacted output, but does not itself destroy every superseded object-store file immediately. `XF-43` (subject `ERASE` and `organization_purge`) and `XF-9` must account for this: tune the GC horizon / force GC or prefix deletion for the stated purge SLA, and do not describe `xtdb_compacted` as immediate physical destruction of all superseded objects unless GC completion or prefix destruction is separately confirmed.

### 4. `FOR SYSTEM_TIME AS OF` latency on 10,000 records (`spike_concurrency.rs`)

`as_of_latency_on_10000_records` inserts 10,000 records in 20 batched `INSERT INTO ... RECORDS {...}, {...}` transactions (3.34 s total), captures the max row `_system_from`, warms 10 iterations, then measures 100 full-table scans (`SELECT COUNT(*) ... FOR SYSTEM_TIME AS OF $1::TIMESTAMPTZ`, returning 10,000) and 200 point lookups (`SELECT ... FROM latency_records FOR SYSTEM_TIME AS OF $1::TIMESTAMPTZ WHERE _id = $2::UUID`, returning the requested row) over the 10,000-record table. Result (`spike-run.log`):

```text
AS OF 10k records: insert=3.338553792s full_scan(n=100) p50=3.52ms p95=5.19ms p99=7.59ms; point_lookup(n=200) p50=3.79ms p95=6.76ms p99=10.18ms
```

Both full-scan and point-lookup p95 are far below the 60 ms DoD threshold.

## Outcome

**Go** for `XF-3` semantics on the pinned XTDB `2.2.1` image; **Plan B2b is not activated**.

- Concurrent `idempotency_records` `ASSERT` is deterministic: 1 commit, 9 conflicts, deterministic replay vs `409` on `request_hash` mismatch, expired-key overwrite and post-`ERASE` key reuse all work; `ERASE` removes prior system-time history.
- Concurrent `dag_versions` CAS with 20 writers and jittered exponential retry/backoff meets the DoD on the `!Local` fixture: 73.58 tx/s, attempt p95 17.70 ms, 0 cycles, 200/200 edges, final version 200; opposite-direction cycle race commits exactly one direction per pair and rejects the other in memory.
- `ERASE` + compaction criterion is confirmed with the public-surface mechanism above; `FOR ALL SYSTEM_TIME` and prior `AS OF` return no erased rows, new compacted files omit erased markers, but superseded object-store files remain until GC retention.
- `FOR SYSTEM_TIME AS OF` p95 on 10,000 records is 5.19 ms (full scan) / 6.76 ms (point lookup), below 60 ms.

Restrictions and follow-ups (`[REQUIRES VERIFICATION]` / owning tasks):

- `XF-43`/`XF-9` (`R7-GDPR-01`): document and test the GC-retention boundary for superseded XTDB object-store files; choose and prove the concrete GC/prefix cleanup step needed for the stated `ERASE`/purge SLA on the pinned image. XTDB 2.2.1 has no per-erasure compaction-complete API; the block-upload + compactor-job + `FOR ALL SYSTEM_TIME` confirmation must be re-verified on XTDB upgrades.
- Performance throughput of `dag_versions` CAS was measured on the `!Local` fixture because the existing Kafka/S3 fixture is tuned for block-boundary tests (`rowsPerBlock: 2`, `flushDuration: PT1S`). Validate concurrent CAS throughput on the team Kafka/S3 profile and real block settings in the Block 1 load/chaos gates (`XF-30`/`XF-61`) before relying on a production SLO; the pinned image's JVM is highly sensitive to cold-start/warm-up, so benchmarks need a warm-up phase as implemented here.
- No `R7-*` semantics beyond the supporting `R7-GDPR-01` compaction evidence are closed by `XF-3`; `XF-4` remains for `X-Tx-Id`/`xt.txs` ordering, Projector watermarks, `ERASE` without events and `XTDB_SKIP_DBS`.

## Clearance records

Not a clearance task; no clearance record applies.
