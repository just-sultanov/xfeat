# XF-4 — XTDB 2.2.1 spike (part 3): `X-Tx-Id`, `xt.txs` ordering, two-step `Projector` and `XTDB_SKIP_DBS`

## Question and gate

- Issue: [#4](https://github.com/just-sultanov/xfeat/issues/4) (`XF-4`).
- Gate: Block 0 start gate; `XF-2`/`XF-3`/`XF-4` run first and block Block 1.
- Owning revision-7 control: `R7-XTDB-01` (transaction correlation / projector: no assumption of gapless `_id`, late lower IDs excluded, `system_time` join proven or replaced by correlation ID, `observed`/`applied`/`blocked` watermarks). The `ERASE` without `domain_events` evidence also supports the `R7-GDPR-01` watermark barrier owned by later tasks.
- Upstream-delta register: [XTDB 2.2.1 upstream documentation delta register](../reference/xtdb-upstream-deltas.md) (rows D1, D5, D9, D11).
- DoD items covered here:
  - `X-Tx-Id` is obtained after commit and its mechanism on XTDB 2.2.1 is confirmed;
  - `xt.txs._id` ordering has no late lower IDs under concurrent commits, and `_id` is not assumed gapless;
  - `xt.txs.system_time` is unique under concurrent commits and the `domain_events` ↔ `xt.txs` join is correct, with matching `event_batch_id` in event data and `user_metadata`;
  - the two-step `Projector` query never splits a transaction, including a transaction with more events than `tx_batch_limit`;
  - observed/applied/blocked watermarks behave correctly for a poison event, aborted transactions, `ERASE` transactions without `domain_events`, and empty transactions;
  - the `XTDB_SKIP_DBS` recovery runbook is verified by reproduction for a failed `organization_b` log.

## Environment

- Check date: 2026-12-28.
- Base commit: `f07b39c` (`main` at task start; spike changes are in the same change as this record).
- Local environment: macOS 27.3.1 arm64 (Apple M4 Max), Docker `29.10.2`, Docker Compose `v5.8.1`, `mise` `2026.12.19 macos-arm64`, `fnox` `1.55.0`.
- Toolchains verified by `mise run spike:xf2:test`: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`.
- Rust dependencies pinned by `Cargo.lock`: `tokio-postgres 0.7.19`, `deadpool-postgres 0.15.0`, `tokio 1.55.1`, `uuid 1.30.0`, `chrono 0.4.46`, `serde_json 1.0.157` (no new crate dependencies were added for this spike).
- Image from `deploy/docker-compose.dev.yml` and the ephemeral spike containers:
  - XTDB `ghcr.io/xtdb/xtdb-aws:2.2.1@sha256:2d0dd1d7cf24b98651c323e6cf3d1dfc173edd1bb921e7423cfbeb3ecc3e7d9c` (reports `Starting 2.2.1 [73ec0f0]`);
  - Apache Kafka `4.4.0` (`sha256:833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f`), SeaweedFS `4.59` (`sha256:99e4fa17c0e5e449e75faa67957a6216b4c342f9c5ab868474c25d5f028c3aef`), PostgreSQL `19` + pgvector `1.0` (`sha256:982950097fbc56a7e66f3e2a064d767c7421bd58cf879d9ea1e4be403e2bb837`).
- Fixture configs used by the XF-4 tests:
  - `crates/xfeat-xtdb/tests/fixtures/xtdb-kafka.yaml` — in-memory primary, Kafka/S3 remotes, `rowsPerBlock: 2`, `flushDuration: PT1S`; used for the `X-Tx-Id`/concurrent `xt.txs` test and the two-step `Projector` test;
  - `crates/xfeat-xtdb/tests/fixtures/xtdb-recovery.yaml` — primary `!Local` log/storage under the recovery volume, Kafka/S3 remotes for `organization_a`; the `organization_b` secondary database uses its own `!Local` log/storage paths so its log directory can be removed and restored between container restarts.
- Reference DDL validation: the tests exercise `domain_events` with `event_batch_id` and the PG `sync_watermarks` shape; as a result of this spike the reference schema now documents `domain_events.event_batch_id` and uses `-1` as the initial `sync_watermarks` cursor (see _Findings and sync_ below).

## Reproduction

From the repository root (requires Docker/Compose; starts the dev stack, runs the XF-2/XF-3/XF-4 tests, and removes ephemeral containers, the recovery volume, plus `xtdb-spike-*` topics and the `spike/` S3 prefix):

```bash
mise run spike:xf2:test
mise run check
```

`mise run spike:xf2:test` executes:

```bash
cargo test -p xfeat-xtdb --lib
XFEAT_XTDB_SPIKE_KAFKA_PORT=5436 \
XFEAT_XTDB_SPIKE_LOCAL_PORT=5435 \
XFEAT_XTDB_SPIKE_AUTHZ_PORT=5434 \
XFEAT_XTDB_SPIKE_POISON_PORT=5438 \
XFEAT_XTDB_SPIKE_FILER_URL=http://127.0.0.1:8888 \
XFEAT_XTDB_SPIKE_IMAGE='ghcr.io/xtdb/xtdb-aws:2.2.1@sha256:2d0dd1d7cf24b98651c323e6cf3d1dfc173edd1bb921e7423cfbeb3ecc3e7d9c' \
XFEAT_XTDB_SPIKE_RECOVERY_PORT=5439 \
XFEAT_XTDB_SPIKE_RECOVERY_HEALTH_PORT=8089 \
  cargo test -p xfeat-xtdb --test spike --test spike_concurrency -- --ignored --test-threads=1 --nocapture
```

Key output excerpts are below and the run is reproducible with `mise run spike:xf2:test`. `mise run dev:down` stops the dev stack after the spike.

## Evidence

### 1. `X-Tx-Id` and `user_metadata` correlation (`x_tx_id_correlation_and_system_time_uniqueness_under_concurrency`)

A fresh `organization_<uuid_with_underscores>` database starts `xt.txs._id` at `0` (the first transaction in the test is the DDL batch).

- A mutation opened with `BEGIN READ WRITE WITH (METADATA = { xfeat_request_id: '...', event_batch_id: '...' })` stores the metadata map in `xt.txs.user_metadata`; after `COMMIT`, the transaction `_id` is read from `xt.txs` by the unique request correlation. In the clean run: `request_metadata_tx_id=1`.
- `SHOW AWAIT_TOKEN` returns an opaque base64 token (recorded only as `await_token_obtained=true` in the log; the ephemeral value is not committed). A separate connection opened with `BEGIN READ ONLY WITH (AWAIT_TOKEN = '<token>')` observes the committed entity. The token is usable as a read-visibility barrier, but it is not itself the numeric `X-Tx-Id`; the numeric ID is obtained from the correlated `xt.txs` row.
- `xt.txs.user_metadata` is returned by pgwire as a native struct/record: `CAST(user_metadata AS VARCHAR)` renders EDN-like text; equality/`LIKE` on the cast works for lookup. `CAST(_id AS BIGINT)`, `CAST(system_time AS VARCHAR)`, `CAST(committed AS VARCHAR)` and `CAST(error AS VARCHAR)` are the tokio-postgres-safe projections.
- The `domain_events` row inserted in the same transaction joins to the `xt.txs` row on `d._system_from = t.system_time` exactly once and its `event_batch_id` equals the value in `user_metadata`.

Output (`spike-run.log`):

```text
XF-4 X-Tx-Id: await_token_obtained=true request_metadata_tx_id=1; event_join_rows=81;
```

### 2. `xt.txs._id` ordering and `system_time` uniqueness under concurrency

The test opens 16 concurrent writers × 5 sequential transactions = 80 committed domain transactions (each inserting an entity + a `domain_events` row with a unique `event_batch_id`), plus 1 pre-test correlated transaction, plus 4 concurrent transactions that fail `ASSERT 1 = 0` (aborted), with one observer polling the full ordered `xt.txs._id` set while writes run.

Result (`spike-run.log`):

```text
XF-4 system_time concurrency: txs=86 distinct_system_time=86 committed_metadata_txs=81 aborted_txs=4 observer_snapshots=281 late_lower_ids=[] first_tx_id=0
```

- **No late lower IDs**: 281 observer snapshots across the concurrent writes saw no new ID below the previously observed maximum (`late_lower_ids=[]`), and the observer's final union equals every final `xt.txs` row.
- **`system_time` uniqueness**: all 86 rows (81 committed metadata transactions, 4 aborted transactions, 1 DDL transaction) have distinct `system_time` values; sorted by `_id`, `system_time` is strictly increasing. The `domain_events` join returns every history row exactly once (`event_join_rows=81`, matching the 81 committed metadata transactions) and every event's `event_batch_id` matches its transaction's `user_metadata`.
- **Aborted transactions** (`committed = false`): each has a non-empty terminal `error` and no `domain_events`; all 4 are present in the ordered enumeration and counted in the unique `system_time` set.
- **`_id` is not gapless**: `_id` is the XTDB log message ID and jumps; e.g. the clean `Projector` run below observed 8 transactions with a maximum applied `_id` of 26, and a local-log probe started at `0` then jumped to `739`. The implementation must use ordered `_id > cursor` enumeration and never count on contiguous IDs.

### 3. Two-step `Projector`: batch integrity, watermarks, poison and `ERASE` without events (`two_step_projector_batch_integrity_watermarks_and_erase`)

The test uses `tx_batch_limit = 4` and commits, in order:

1. a normal transaction with 2 `domain_events`;
2. a transaction with **12** `domain_events` (greater than `tx_batch_limit`) and an entity update;
3. a transaction with a simulated poison event (`payload = {"simulate_poison":true}`);
4. a normal transaction with 1 event;
5. an aborted transaction (`ASSERT 1 = 0`), terminal `committed = false`, no events;
6. an `ERASE FROM projector_entities` transaction with no `domain_events` (entity absent from `FOR ALL SYSTEM_TIME FOR ALL VALID_TIME`);
7. a normal transaction after the `ERASE` with 1 event.

The simulated `Projector` implements the documented two-step SQL: step 1 selects whole `xt.txs` rows with `_id > last_observed ORDER BY _id ASC LIMIT tx_batch_limit`; step 2 reads all `domain_events` for the selected `[min_tx_id, max_tx_id]` range with `FOR ALL SYSTEM_TIME FOR ALL VALID_TIME` joined on `_system_from = system_time`, requires matching `event_batch_id`/`user_metadata` correlation, and fails closed when correlation is missing/ambiguous.

Output (`spike-run.log`):

```text
XF-4 projectors: tx_batch_limit=4 observed_batches=3 observed_txs=8 blocked_at=7 max_applied=26 big_tx_events=12 erases_without_events=1 aborted_txs_advanced=1 applied_events=17 poison_after_repair=true initial_tx_id=0
```

Verified behaviour:

- **No transaction splitting**: with `tx_batch_limit = 4`, the transaction with 12 events is selected once and step 2 returns all 12 events in the same batch; 8 transactions were enumerated in 3 ordered batches with exact coverage of the final `xt.txs` set and no late lower IDs.
- **Three watermarks**: before repairing the poison event, `blocked_at = tx 7` (the poison transaction), `last_applied` stays on the last clean prefix (does not jump over the poison transaction), while `last_observed` advances past the poison transaction to the end of the log. After the poison is resolved/replayed (`repaired_poison = true`), `blocked_at` clears and `last_applied` catches up to `last_observed = max_applied = 26`.
- **Aborted transaction**: the terminal `committed = false` transaction with a non-empty error and zero events is applied as an empty transaction and advances `last_applied` (only after the poison is repaired in this run).
- **`ERASE` without events**: the `ERASE` transaction has zero `domain_events` and still advances `last_applied`; the entity is gone from all history. While the earlier poison blocks the prefix, the `ERASE` barrier (`last_applied >= erase_tx_id`) is not yet satisfied; after repair it is.
- **Batch/event count**: 17 applied events total (2 + 12 + 1 + 1 + 1), with unique event IDs.
- **Initial watermark sentinel**: since the first `xt.txs._id` is `0`, the projector starts its cursor at `-1`. Starting at `0` (the previous reference schema default) would skip tx `0` because of the strict `_id > cursor` predicate; this is now synchronized in `docs/reference/database/postgres-schema.sql` and `docs/architecture/data-and-storage.md`.

### 4. `XTDB_SKIP_DBS` recovery runbook (`skip_dbs_runbook_recovers_organization_b_log_failure`)

The recovery fixture starts a dedicated XTDB node with primary `!Local` storage/log in a Docker volume, `organization_a` on Kafka/S3, and `organization_b` on its own `!Local` log/storage under the same volume. The test reproduces the failure and recovery:

1. Attach both databases, create `recovery_items`, insert 2 rows in each, and let the primary catalog block and secondary blocks flush.
2. Stop the node, back up `/var/lib/xtdb/recovery/org_b_log`, and remove the live log directory (simulating an unavailable/lost log for `organization_b`).
3. Start the node without `XTDB_SKIP_DBS`: startup fails with `Database 'organization_b_...' failed to start due to an invalid transaction log state (the log is empty) that does not correspond with the latest processed message (epoch=0 and offset=3345)`.
4. Start the node with `XTDB_SKIP_DBS=<organization_b_database>`: the node becomes ready; `organization_a` remains readable and writable (3 rows after an insert); `organization_b` is dormant and excluded from connections and cross-database queries; its configuration is preserved in the primary block catalog.
5. Stop the node, restore the backed-up `org_b_log`, remove `XTDB_SKIP_DBS`, and restart: the node becomes ready; `organization_a` still has 3 rows and `organization_b` has its 2 rows and accepts a new insert (3 rows).

Output (`spike-run.log`):

```text
XF-4 recovery phase: initial node ready
XF-4 recovery phase: org_b log backed up and removed
XF-4 recovery phase: startup without skip failed as expected
XF-4 recovery phase: node ready with XTDB_SKIP_DBS
XF-4 recovery phase: org_b log restored
XF-4 recovery phase: node ready after removing XTDB_SKIP_DBS
XF-4 XTDB_SKIP_DBS: startup_without_skip=failed_as_expected skip_ready=ok org_a_writable=ok org_b_dormant=ok restore_log_and_restart=ok org_a_rows=3 org_b_rows=3 topics_cleanup=task_trap
```

Operator runbook (verified steps):

1. Stop all XTDB nodes in the cluster (apply the change atomically to every node).
2. Identify the failing secondary database in startup logs; back up its storage if needed.
3. Start all nodes with `XTDB_SKIP_DBS=<database_name>` (or `skipDbs` in node config). The database is dormant: its configuration stays in the primary block catalog and survives future block writes, the node health is not affected by it, and other organizations continue serving queries and writes.
4. Recover the underlying log (for example restore the missing/emptied log directory or recreate the Kafka topic with its records), then stop the nodes, remove `XTDB_SKIP_DBS`, and restart. The database resumes from its existing storage and log state.
5. If the log is irrecoverable, the XTDB-documented alternative is `DETACH DATABASE <database_name>` while dormant to remove it permanently (not exercised by this spike); if storage is intact and a new empty log generation is desired, the out-of-sync-log epoch procedure must be used instead. The permanent `DETACH` / epoch branches require a separate storage/erase decision in `XF-43`/`XF-9`.

## Outcome

**Go** for all `XF-4` DoD items on the pinned XTDB `2.2.1` image; **Plan B2a/B2b are not activated**.

- `X-Tx-Id` is obtained by reading `xt.txs._id` by the unique `xfeat_request_id`/`event_batch_id` in `xt.txs.user_metadata` after commit; `SHOW AWAIT_TOKEN` is confirmed as an opaque read barrier, not a numeric ID.
- `xt.txs._id` has no late lower IDs on concurrent commits; `xt.txs.system_time` is unique under 16 concurrent writers (86/86 distinct, strictly increasing), and the `domain_events` ↔ `xt.txs` join is exact; `domain_events.event_batch_id` matches `user_metadata`.
- The two-step `Projector` never splits a `> tx_batch_limit` transaction, advances `last_applied` on aborted and empty `ERASE` transactions only as whole transactions, keeps `blocked_at`/`last_applied` behind a poison transaction while `last_observed` may advance, and catches up after repair.
- `XTDB_SKIP_DBS` recovers a failed `organization_b` log without affecting `organization_a`, and restoring the log and removing the variable resumes `organization_b`.

## Findings and sync applied in this change

- **Initial watermark sentinel**: `xt.txs._id` starts at `0`; the previous `sync_watermarks` default `0` with `_id > $last_tx_id` would skip tx `0`. Updated `docs/reference/database/postgres-schema.sql` (`DEFAULT -1`) and `docs/architecture/data-and-storage.md` (initial row `(-1, -1, NULL)` and explanation). `XF-18` must initialize watermark cursors at `-1` and wait for `last_applied_tx_id >= X-Min-Tx-Id` only after tx `0` is applied.
- **Event correlation column**: added `event_batch_id` to the `domain_events` reference example and domain-model description, matching `xt.txs.user_metadata.event_batch_id`; the `system_time` join is allowed as proven here and must be re-verified on XTDB upgrades.
- **`System_time`/`user_metadata` pgwire access**: `xt.txs` system columns are safest read with explicit casts (`CAST(_id AS BIGINT)`, `CAST(system_time AS VARCHAR)`, `CAST(committed AS VARCHAR)`, `CAST(error AS VARCHAR)`, `CAST(user_metadata AS VARCHAR)`).

## Restrictions and follow-ups (`[REQUIRES VERIFICATION]` / owning tasks)

- Re-run the concurrency/ordering and `system_time` uniqueness assertions on any XTDB upgrade; XTDB 2.2.1's behavior is verified on the pinned image only.
- `XF-18`/`XF-30` must implement the Projector with the `-1` cursor sentinel, whole-transaction batches, fail-closed correlation checks, and `blocked_at_tx_id`/`last_applied_tx_id` barrier semantics in production code; this spike validates the SQL/transport semantics, not the production `Projector`.
- `XF-43`/`XF-9` must account for the `XTDB_SKIP_DBS` dormant-database runbook when designing `organization_purge`/restore and must verify the permanent `DETACH` and out-of-sync-log epoch alternatives for their purge/restore SLAs.
- The recovery test uses a local-log secondary database to isolate the log failure; validate the same runbook on the team Kafka/S3 profile (`XF-9`/`XF-60`).

## Clearance records

Not a clearance task; no clearance record applies.
