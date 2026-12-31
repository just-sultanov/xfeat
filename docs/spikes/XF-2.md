# XF-2 — XTDB 2.2.1 spike (part 1): pgwire, types, dynamic `ATTACH DATABASE` and authz

## Question and gate

- Issue: [#2](https://github.com/just-sultanov/xfeat/issues/2) (`XF-2`).
- Gate: Block 0 start gate; `XF-2`/`XF-3`/`XF-4` run first and block Block 1.
- Owning revision-7 control: `R7-XTDB-02` (async `DETACH`, confirmed teardown, per-organization object-store prefix/key isolation).
- Upstream-delta register: [XTDB 2.2.1 upstream documentation delta register](../reference/xtdb-upstream-deltas.md) (rows D1, D3, D4, D5, D6, D11).
- DoD items covered here:
  - 0 pgwire and type-mapping errors across the `xfeat-xtdb` prototype and its integration suite;
  - idempotent handling of a repeated `ATTACH`, asynchronous `DETACH` teardown and recovery after `xtdb/db-being-detached` for both `!Kafka` and `!Local`;
  - object-store prefix/key isolation for each organization database and cleanup without affecting a neighboring tenant;
  - recorded pgwire router scheme and Plan B2a/B2b conclusions;
  - `api/openapi.yaml`/protobuf/CBOR contract validation in CI is **not applicable to XF-2**: no such contract is introduced by this spike (the repository has no `api/openapi.yaml`, `proto/` or CBOR schemas yet; contract validation belongs to `XF-15`/`R7-API-01`). The crate's Rust unit and integration tests compile and pass, and `mise run check` passes.

## Environment

- Check date: 2026-12-28.
- Base commit: `0f06b29` (`main` at task start; spike changes are on the `xf-2-xtdb-spike` branch in the same change as this record).
- Local environment: macOS 27.3.1 arm64, Docker `29.10.2`, Docker Compose `v5.8.1`, `mise` `2026.12.19 macos-arm64`, `fnox` `1.55.0`.
- Toolchains verified by `mise run test:integration -- -p xfeat-xtdb` / `mise run check`: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`.
- Rust dependencies pinned by `Cargo.lock`: `tokio-postgres 0.7.19`, `deadpool-postgres 0.15.0`, `tokio 1.55.1`, `uuid 1.30.0`, `chrono 0.4.46`, `serde_json 1.0.157`.
- Images from `deploy/docker-compose.dev.yml`:
  - XTDB `ghcr.io/xtdb/xtdb-aws:2.2.1@sha256:2d0dd1d7cf24b98651c323e6cf3d1dfc173edd1bb921e7423cfbeb3ecc3e7d9c` (reports `Starting 2.2.1 [73ec0f0]`);
  - Apache Kafka `4.4.0` (`sha256:833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f`);
  - SeaweedFS `4.59` (`sha256:99e4fa17c0e5e449e75faa67957a6216b4c342f9c5ab868474c25d5f028c3aef`);
  - PostgreSQL `19` + pgvector `1.0` (`sha256:982950097fbc56a7e66f3e2a064d767c7421bd58cf879d9ea1e4be403e2bb837`).

The original ephemeral XTDB spike containers used the same pinned XTDB image and these historical fixture configs (equivalent embedded payloads now live in `crates/xfeat-test-support/tests/fixtures/`):

- `crates/xfeat-xtdb/tests/fixtures/xtdb-kafka.yaml` — in-memory primary, Kafka/S3 `remotes`, `indexer.rowsPerBlock: 2`, `flushDuration: PT1S`, node-level `diskCache`;
- `crates/xfeat-test-support/tests/fixtures/xtdb-local.yaml` — `log: !Local` and `storage: !Local` (single-node profile shape);
- `crates/xfeat-xtdb/tests/fixtures/xtdb-authz.yaml` — `authn: !UserList` with `xtdb` superuser and non-superuser `alice` (throwaway test passwords only).

## Reproduction

From the repository root (requires Docker; the integration tests start their own isolated container stacks and remove their containers, networks, volumes and test prefixes on completion):

```bash
mise run test:integration -- -p xfeat-xtdb
mise run check
```

The migrated XF-2/XF-3/XF-4 scenarios run through the `databases`, `concurrency` and `dag_cas` integration targets in default parallel mode without `fnox`, environment exports or a dev stack. XF-3 extended the shared integration target with the concurrent scenarios; the key output excerpts below are original spike output, and current reproduction uses `mise run test:integration -- -p xfeat-xtdb`.

## Evidence

The excerpts and counts below are historical output from the original XF-2 spike run, preserved verbatim; they are not a rerun of the migrated integration tests.

### Automated suite (clean run)

- 11 unit tests and 5 integration tests passed; 0 pgwire and 0 type-mapping errors.
- Key output:

```text
prefix isolation: organization A has 5 block objects, organization B has 4 block objects
reattach after DETACH: 19 attempts, 497.964709ms
Kafka-backed teardown completed after 475.4935ms
!Local cycle 0: reattach attempts=1, elapsed=5.109042ms
!Local teardown completed after 5.028208ms
column _id: type=uuid oid=2950
column organization_id: type=uuid oid=2950
column retry_count: type=int8 oid=20
column created_at: type=timestamptz oid=1184
column tags: type=_text oid=1009
column allowed_project_ids: type=json oid=114
column numbers: type=_int8 oid=1016
column payload: type=text oid=25
column meta_text: type=text oid=25
binary DateTime<Utc> TIMESTAMPTZ parameter accepted: false
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out
```

### Dynamic `ATTACH` / `DETACH` (`!Kafka` + S3)

- `ATTACH DATABASE <db> WITH $$ ... $$` works at runtime for Kafka-backed log and S3 storage; both organization databases received separate Kafka topics (`xtdb-spike-<uuid>`, `xtdb-spike-<uuid>-replica`) and separate S3 prefixes (`organizations/<uuid>`, test namespace `spike/organizations/<uuid>`).
- Repeating `ATTACH` for an already attached database returns `xtdb/db-exists` (`Database already exists`). The provisioning saga must treat this code as an idempotent success check, not as a new attach.
- `DETACH DATABASE` returns once the database is hidden from queries (immediate connection fails with `database '...' does not exist`), while resource teardown continues asynchronously:
  - an immediate re-`ATTACH` returns `xtdb/db-being-detached`; the bounded retry loop in the test succeeded after 18–19 attempts (20 ms retry interval, ~475–520 ms total) and preserved all rows;
  - XTDB 2.2.1 has no public "teardown complete" API. A non-destructive probe works: `ATTACH DATABASE <db> WITH $$ partitions: 2 $$` returns `xtdb/db-exists` while attached, `xtdb/db-being-detached` while detaching, and `xtdb/multi-partition-not-yet-enabled` once teardown has completed. Measured teardown was ~472–485 ms for the Kafka-backed database;
  - `DETACH` does **not** delete S3 objects or Kafka topics. Deleting the detached organization A prefix (`DELETE /buckets/xfeat-xtdb/<prefix>?recursive=true` → HTTP 204) left organization B's prefix objects and data intact; both tenants' objects were verified to stay under their own prefix only.
  - The node-level `diskCache` is shared across databases and XTDB documentation states detaching does not remove its cached files; purge must wipe/isolate the cache as well (follow-up verification for `XF-43`/`XF-9`).
- Compensating rollback / failed attach: an `ATTACH` whose storage/log cannot be opened (for example an unknown S3 remote) returns `xtdb.error/unknown` with `Failed to open database` and leaves the `AttachDatabase` message in the primary source log. Subsequent primary writes fail with `Ingestion stopped`; repeating the `ATTACH` does not recover. The `XTDB_SKIP_TXS` mechanism only skips transaction messages, not attach messages. Provisioning must preflight Kafka/S3/log reachability before `ATTACH`; a failed open must be treated as a fatal source-log incident, not an in-place retryable step.
- `!Local`: repeated `ATTACH` returns `xtdb/db-exists`; `DETACH` hides the database and teardown completes within ~5 ms. In 3 cycles and 10 same-message `DETACH; ATTACH` probes, the immediate `ATTACH` succeeded on the first attempt (no `db-being-detached` observed because teardown finished before the next statement). It uses the same asynchronous `DatabaseCatalog.detach` path and the same bounded retry handler proven under `!Kafka`; no `!Local`-specific behavior was observed.

### Authz model and pgwire router

- With `authn: !UserList` (no trust rules), wrong passwords are rejected (`xtdb.authn/failed`). `pg_user` reports `xtdb` as `usesuper = true` and `alice` as `usesuper = false`.
- Authorization in XTDB 2.2.1 is limited to the superuser/role distinction:
  - non-superuser `alice` can `ATTACH`/`DETACH`, write and query, and read another attached database with a qualified name (`SELECT _id FROM <other_db>.t`);
  - `GRANT`/`REVOKE` are superuser-only (`xtdb/not-authorized`) and only allowed on the primary `xtdb` database (`xtdb/role-membership-non-primary`);
  - role membership (`pg_auth_members` / `xt.role_membership`) is recorded but grants no object privileges and does not restrict cross-database access;
  - there is no `REVOKE ATTACH DATABASE` and no per-database privilege check. A non-superuser role therefore does not isolate tenants inside a shared cluster.
- Router prototype in `xfeat-xtdb`: a thin TCP pgwire proxy with a per-user database allowlist. It parses the startup packet, answers SSL/GSSENC requests with `N` (plaintext-only prototype), defaults a missing database to the user name, rejects a non-allowlisted `(user, database)` pair with a FATAL `3D000` error (`database "..." is not allowed for user "..."`), and forwards an allowed startup packet and subsequent traffic bidirectionally. Tests confirmed `alice -> allowed database` works and both `alice -> other database` and `xtdb -> alice's database` are rejected before reaching XTDB.
- Residual limitation: the allowlist is connection-level. On an allowed connection, a client can still run cross-database SQL or `ATTACH`/`DETACH` because XTDB has no object privileges. Hardened `shared_cluster` therefore combines:
  1. the static `XtdbClient` validator (prototype rejects `organization_*`/`xtdb` qualified references and `ATTACH`/`DETACH` while allowing same-database/schema names, string literals and comments);
  2. the optional pgwire router allowlist (per-organization credentials in `!UserList` plus database allowlist);
  3. if stronger isolation is required, a SQL-inspecting router or `dedicated_cluster` (physical isolation).
     The prototype router does not terminate TLS; production deployment needs TLS on the proxy/XTDB path (`XF-17`/`XF-60`).

### Type mapping and `deadpool-postgres`

Observed pgwire types and tokio-postgres mappings:

| XTDB value               | pgwire type (OID)                  | Rust mapping                                       | Notes                                                                                                                            |
| ------------------------ | ---------------------------------- | -------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `UUID`                   | `uuid` (2950)                      | `uuid::Uuid`                                       | parameter must be text with `$1::UUID`; binary `Uuid` is rejected (`WrongType { postgres: Text, rust: "uuid::Uuid" }`)           |
| `TIMESTAMPTZ`            | `timestamptz` (1184)               | `chrono::DateTime<Utc>`                            | parameter must be text with `$1::TIMESTAMPTZ`; binary `DateTime<Utc>` rejected                                                   |
| `BIGINT`                 | `int8` (20)                        | `i64`                                              | parameter must be text with `$1::BIGINT`; binary `i64` rejected                                                                  |
| `VARCHAR[]`              | `_text` (1009)                     | `Vec<String>`                                      | works directly (`tags`)                                                                                                          |
| `BIGINT[]`               | `_int8` (1016)                     | `Vec<i64>`                                         | works directly (`numbers`)                                                                                                       |
| UUID array               | `json` (114)                       | `serde_json::Value`                                | not a native `uuid[]`; not used for JSON contracts                                                                               |
| JSON payload             | no `JSON` type                     | `VARCHAR` -> `String`, then `serde_json::from_str` | `CAST(... AS JSON)` is a parse error; JSON-encoded fields such as `payload` stay `VARCHAR` strings                               |
| native `RECORD`/`OBJECT` | cast to `VARCHAR` is EDN-like text | `String`                                           | `CAST(meta AS VARCHAR)` returned `{"owner" "team-a", "levels" [1 2]}`, not JSON; keep JSON in `VARCHAR` fields such as `payload` |

- `INSERT INTO ... RECORDS { ... }` with UUID, timestamp, bigint, string/numeric arrays and nested records works.
- `FOR SYSTEM_TIME AS OF $1::TIMESTAMPTZ FOR VALID_TIME AS OF $1::TIMESTAMPTZ WHERE _id = $2::UUID` works with text parameters; `_system_from` maps to `DateTime<Utc>`; querying before insertion returns zero rows.
- `deadpool-postgres 0.15.0` with `RecyclingMethod::Fast` and `max_size = 4` served 12 concurrent queries with 0 errors.
- The `XtdbClient` prototype wraps the pool and validates every SQL statement before execution; unit tests cover cross-database references, `ATTACH`/`DETACH` in later statements, quoted identifiers, literals and comments.

## Outcome

**Go with restrictions (`restricted`) for `R7-XTDB-02`; transport and dynamic `ATTACH` are a `go`.**

- Plan **B2a is not activated**: `tokio-postgres`/`deadpool-postgres` over pgwire works with 0 protocol errors once parameters are bound as text with explicit casts and JSON stays in `VARCHAR` strings.
- Plan **B2b is not activated by this spike**: dynamic `ATTACH DATABASE` works for both `!Kafka`+S3 and `!Local`; no pre-provisioned pool or `dedicated_cluster`-only transition is required for functional correctness.
- Proven in this environment: repeat `ATTACH` conflict code; async `DETACH` + `db-being-detached` bounded retry; non-destructive teardown probe; per-organization S3 prefix isolation and cleanup without affecting a neighboring tenant; authz model; pgwire allowlist router; type mappings and time travel.
- Restrictions required for `shared_cluster` purge/provisioning (`R7-XTDB-02`, `XF-9`, `XF-43`):
  1. `storage_detached_at` must be recorded only after confirmed teardown (use the `partitions: 2` non-destructive probe or an equivalent verified mechanism; re-verify on XTDB upgrades).
  2. After teardown, purge must explicitly delete the per-organization S3 prefix and Kafka topics; `DETACH` leaves both. Local `diskCache` entries also survive detach and must be wiped/isolated/encrypted.
  3. `ATTACH` must be preceded by a storage/log reachability preflight; a failed open poisons the primary source log (`Ingestion stopped`) and is not recoverable by `XTDB_SKIP_TXS`.
  4. Tenant isolation in `shared_cluster` relies on `XtdbClient` validation plus the optional pgwire router allowlist; XTDB roles provide no object privileges. Strict physical isolation remains `dedicated_cluster`.

Remaining `[REQUIRES VERIFICATION]` / follow-ups:

- XTDB 2.2.1 exposes no public teardown-completion API; the probe depends on the `partitions > 1` validation error and must be rechecked on upgrades (or replaced by an upstream API/metric).
- Local disk-cache erasure after detach was not experimentally tested in XF-2 (documented XTDB behavior); verify in `XF-43`/`XF-9`.
- TLS/mTLS for the pgwire path and the router is out of scope for this spike; production configuration belongs to `XF-17`/`XF-60`.
- A source-log recovery runbook for a failed `ATTACH` (beyond preflight) is needed for the provisioning saga (`XF-21`/`XF-43`); `XTDB_SKIP_TXS` does not cover attach messages.
- `!Local` never hit `db-being-detached` in this environment because teardown completed within ~5 ms; the shared retry path is proven under `!Kafka`.
- OpenAPI/protobuf/CBOR contract validation in CI is not part of XF-2 (owned by `XF-15`/`R7-API-01`).

## Clearance records

Not a clearance task; no clearance record applies.
