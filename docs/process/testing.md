# Testing

XFeat uses a three-layer test architecture defined by [ADR-0022](../adr/0022-three-layer-test-architecture.md) and constrained by [ADR-0016](../adr/0016-unified-devex-mise-fnox.md). Tests belong to exactly one layer: unit, integration or system. The layer decides where a test lives, which command runs it and which isolation rules apply.

The command surface described here (`test:unit`, `test:integration`, `test`, `test:system` and `test:system:<suite>`) is the target established by ADR-0022. It is implemented by the `#141` migration tasks (including `#149` for the command surface and `#143`–`#148` for the shared support crate); until those tasks land, confirm what is available with `mise tasks --no-global` instead of assuming a layer task exists. The runtime `mise run check` remains Docker-free and runs only the unit layer.

## Test layers

| Layer       | Purpose                                                                                      | Location                                                                                   | Command                                                                   |
| ----------- | -------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------- |
| Unit        | Pure logic, parsing, validation, state machines, in-process fakes and contract checks        | `#[cfg(test)]` modules in `crates/<crate>/src/**` and pure `crates/<crate>/tests/` targets | `mise run test:unit`                                                      |
| Integration | Real PostgreSQL, XTDB, SeaweedFS, Kafka and in-process server/worker boundaries              | `crates/<crate>/tests/<feature>.rs`, fixtures in `crates/xfeat-test-support/`              | `mise run test:integration` and `mise run test:integration -- -p <crate>` |
| System      | Full Compose topologies, cross-process suites, browsers, privileged sandboxes, host microVMs | `crates/xfeat-system-tests/`, task scripts under `mise-tasks/test/system/`                 | `mise run test:system` and `mise run test:system:<suite>`                 |

### Unit layer

- **Purpose:** logic that needs no external service, Docker, network or host process.
- **Location:** `#[cfg(test)]` modules next to the code in `crates/<crate>/src/**`; a pure target under `crates/<crate>/tests/<feature>.rs` is allowed only when it needs no external service.
- **Naming:** descriptive behavior names; test targets use feature names, never `spike*`.
- **Rules:** deterministic, fast, no Docker, no network, no `#[ignore]`, no `XFEAT_*` environment contract.
- **Command:** `mise run test:unit` runs `cargo test --locked --workspace --lib --bins`. `mise run rust:test` delegates to `test:unit` or is replaced so the definition exists once. `mise run check` and the CI `checks` job run only this layer.

### Integration layer

- **Purpose:** tests against real PostgreSQL 19, XTDB 2.2.1, SeaweedFS 4.59, Kafka 4.4.0 and in-process server and worker boundaries: schema, roles, `FORCE RLS`, signed tenant context, migrations, repositories, BlobStore, WORM audit export, REST and gRPC handlers, projector and reconciler.
- **Location:** normal, non-`#[ignore]` test targets at `crates/<crate>/tests/<feature>.rs`; shared fixtures and stack composition helpers live in `crates/xfeat-test-support/` (`publish = false`).
- **Naming:** use descriptive feature names such as `repository.rs`, `blob_store.rs`, `worm_audit.rs` or `projector.rs`. Do not use `spike.rs`, `spike_concurrency.rs` or task-numbered filenames.
- **Tooling:** `testcontainers-rs` is pinned in `[workspace.dependencies]` with an exact version; in this workspace `testcontainers` has the `watchdog` feature enabled. Fixtures use `GenericImage` with images pinned by exact tag plus `sha256` digest in one module of `xfeat-test-support`, container wait strategies instead of shell loops, and container `exec` for `psql` and `weed`.
- **Command:** `mise run test:integration`, or `mise run test:integration -- -p <crate>` for one crate.

### System layer

- **Purpose:** cross-process, multi-service and platform-specific suites that cannot run as ordinary `testcontainers` integration tests: the full Compose topology, backup and restore with named volumes and WORM perimeters, browser and WASM UI suites, Linux Kata and gVisor sandboxes, macOS libkrun and krunkit microVMs, and tests that drive Docker directly.
- **Location:** the planned workspace crate `crates/xfeat-system-tests/` (`publish = false`), task scripts under `mise-tasks/test/system/` and Compose definitions under `deploy/`. Reuse `deploy/docker-compose.dev.yml` only when it is the exact topology; otherwise add a test Compose file.
- **Naming:** suites use explicit names matching their tasks: `sandbox-linux`, `git-sandbox`, `pause-resume`, `backup-restore`, `web` and `macos-microvm`.
- **Rules:** scripts check prerequisites up front and fail with a clear message when the host cannot run the suite; they trap `EXIT` and run `docker compose down -v` on both success and failure; they use unique container names and dynamic host ports; they do not depend on an already-running `dev:up` stack unless they bring up and tear down their own stack. Bash provisioning is allowed where orchestration, privileged devices, host binaries or browser automation require it.
- **Command:** `mise run test:system` for hosted-verifiable suites, and `mise run test:system:<suite>` for one suite.

### Choosing a layer

- Use **unit** when the behavior can be exercised in-process with fakes and no external service.
- Use **integration** when the behavior needs a real service protocol or database and fits in one `cargo test` binary with container fixtures.
- Use **system** when the behavior needs multiple cooperating processes or a complete Compose topology, browser automation, privileged devices, host volumes or a VM.
- If a test could be unit or integration, prefer unit. If it could be integration or system, prefer integration unless the topology itself is under test.

## Commands and argument forwarding

| Command                                   | Effect                                                                      |
| ----------------------------------------- | --------------------------------------------------------------------------- |
| `mise run test:unit`                      | `cargo test --locked --workspace --lib --bins`                              |
| `mise run test:integration`               | Integration targets across the workspace (`cargo test --locked --test '*'`) |
| `mise run test:integration -- -p <crate>` | Integration targets for one crate; forwarded to `cargo test`                |
| `mise run test`                           | Unit layer followed by integration layer                                    |
| `mise run test:system`                    | Hosted-verifiable system suites                                             |
| `mise run test:system:<suite>`            | One named system suite                                                      |

`mise run test:integration` forwards arguments to cargo so `mise run test:integration -- -p <crate>` works. The script never combines `--workspace` with `-p`, because cargo rejects that combination. Put cargo filters and flags after `--`; do not pass them before it.

The command surface is added by the `#141` migration; use `mise tasks --no-global` to verify availability in the current checkout. `mise run check` remains the Docker-free check command for the unit layer.

## How to add a test

### Add a unit test

1. Put a `#[cfg(test)] mod tests` block in the module under `crates/<crate>/src/**`, or add a pure target `crates/<crate>/tests/<feature>.rs` if it needs no external service.
2. Use descriptive behavior names and independent expected values.
3. Avoid Docker, network calls, `#[ignore]` and `XFEAT_*` environment variables.
4. Run `mise run test:unit` once the command surface is present; until then run `mise run rust:test`.

### Add an integration test

1. Choose the services the behavior needs and use the fixture modules and stack composition helpers from `crates/xfeat-test-support/` (`images`, `postgres`, `seaweedfs`, `kafka`, `xtdb` and `stacks`). Do not copy container setup or readiness loops into the test.
2. Add `crates/<crate>/tests/<feature>.rs` with a descriptive feature name. Do not mark tests `#[ignore]`.
3. Hold one stack per test binary with `SharedStack<T>` and take an `Arc` lease in each test:

   ```rust
   static STACK: SharedStack<PostgresXtdbLocalStack> = SharedStack::new();

   let stack = STACK
       .get_or_try_init(PostgresXtdbLocalStack::start)
       .await?;
   ```

   `get_or_try_init` is single-flight: concurrent tests share one factory call and receive leases to the same stack. The holder stores only a `Weak` reference, so dropping the last lease drops the stack and runs fixture cleanup; a factory error leaves the slot empty for retry. Never store the `Arc` itself in a `static`; that would leak containers and volumes until process exit. This is the concrete refinement of the `OnceLock` or `tokio::sync::OnceCell` wording in [ADR-0022](../adr/0022-three-layer-test-architecture.md) and does not edit the ADR.

4. Create a fresh database (`create_isolated_database()`) or schema per test and use unique UUIDv7 tenant or organization identifiers.
5. Read connection details from the typed fixture value returned by the support crate. Do not consume shell-exported URLs or private `XFEAT_XFNN_*` variables.
6. Keep image tags and digests sourced from the support crate `images` module; do not add inline image pins.
7. Run `mise run test:integration -- -p <crate>`. CI matrix entries are crate names, not spike task names.

### Add a system test

1. Decide whether `deploy/docker-compose.dev.yml` is the exact topology. If not, add a test Compose file under `deploy/`; keep its image tags and digests identical to the pins in `xfeat-test-support`.
2. Put Rust fixtures or drivers in the planned `crates/xfeat-system-tests/` crate and the task script at `mise-tasks/test/system/<suite>`.
3. In the script, check platform prerequisites first with a clear failure message, trap `EXIT` to run `docker compose down -v`, avoid fixed container names and host ports, and bring up and tear down everything the suite needs.
4. Expose the suite as `mise run test:system:<suite>`. Add it to `mise run test:system` and to hosted CI only when it is hosted-verifiable.
5. Run `mise run test:system:<suite>` on a supported host once the command surface is present.

## Container isolation

- **One stack per test binary:** declare `static STACK: SharedStack<...> = SharedStack::new();` and obtain an `Arc` lease with `get_or_try_init` in each test; tests within the binary run in parallel and share one started stack. Drop the lease when the test finishes. The holder keeps a `Weak` reference, so the last lease drop runs fixture cleanup instead of leaking a static `Arc` until process exit; concurrent callers wait on one factory call and a failed factory leaves an empty slot for retry. This refines the `OnceLock` or `tokio::sync::OnceCell` wording in [ADR-0022](../adr/0022-three-layer-test-architecture.md) in this guide without editing the ADR.
- **Stack composition helpers:** `xfeat_test_support::stacks` composes the common topologies with unique networks `xfeat-stack-net-<32 lowercase hex>` and generated ephemeral credentials:
  - `PostgresStack`: PostgreSQL only, with `postgres()`, `config()` and `create_isolated_database()`.
  - `PostgresXtdbLocalStack`: PostgreSQL plus XTDB `Local` on the stack network, with `postgres()`, `xtdb()`, `network_name()`, `xtdb_config()`, `create_isolated_database()` and `start_xtdb_node(options)` for additional nodes on the same network.
  - `XtdbKafkaS3Stack`: XTDB `KafkaS3` primary, Kafka and both SeaweedFS perimeters on one network. Startup orders SeaweedFS (buckets plus `seaweedfs` and `s3worm` aliases), Kafka (`kafka` alias) and XTDB (`XtdbKafkaS3::from_fixtures`). Accessors are `xtdb()`, `kafka()`, `seaweedfs()`, `network_name()`, `kafka_s3()`, `xtdb_launch_options(mode)`, `start_xtdb(mode)` and `start_xtdb_with(options)`.
  - `PostgresXtdbKafkaS3Stack`: PostgreSQL plus the full `XtdbKafkaS3Stack`, forwarding the service accessors, node helpers and `create_isolated_database()`.
- **PostgreSQL and extra nodes:** PostgreSQL stays on Docker's default bridge in every stack helper and is reached through its dynamic loopback host port; no `postgres` alias is created. XTDB, Kafka and SeaweedFS attach to the stack network. Extra nodes started through `start_xtdb*` or `start_xtdb_node` always have their network replaced by the stack network; remote modes without caller settings receive the stack's `kafka_s3` settings, and caller volume, `skip_databases` and extra environment entries are preserved. Do not start a second `KafkaS3` primary on the same stack because it shares the Kafka log topics and S3 prefix; use replica or recovery modes for additional nodes. Caller-supplied `XtdbVolume` handles stay with the caller and are removed when the last handle drops.
- **Per-test isolation:** create a fresh database (prefer `create_isolated_database()`) or schema per test and use unique UUIDv7 tenant and organization identifiers so tests never share mutable state.
- **Dynamic endpoints:** let Docker assign host ports and use unique container names and labels. Never use fixed host ports or fixed container names; concurrent local suites must not collide.
- **No serialization:** tests must not require `--test-threads=1`; fix isolation rather than serializing the binary.
- **Readiness:** use container wait strategies (`WaitFor::Healthcheck`, `StdOutMessage`, `Http` or an explicit readiness probe). Never write `wait_*` shell loops in test code.
- **Container commands:** run `psql` and `weed` through container `exec` instead of shelling out to host tools.

## Cleanup and watchdog behavior

The workspace pins `testcontainers` with the `watchdog` feature enabled. Integration tests rely on fixture `Drop` cleanup and the testcontainers watchdog; no out-of-process reaper is added. `mise run check` stays Docker-free.

| Termination path                                                | Containers       | Anonymous volumes | testcontainers networks                                   | Named `XtdbVolume`                 |
| --------------------------------------------------------------- | ---------------- | ----------------- | --------------------------------------------------------- | ---------------------------------- |
| Normal completion or panic unwind (`Drop`)                      | Removed          | Removed           | Fixture-owned and stack networks removed after containers | Removed when the last handle drops |
| Unix first SIGINT, SIGTERM or SIGQUIT (testcontainers watchdog) | Removed (forced) | Removed           | Not removed; residual                                     | Not removed; residual              |
| Unix SIGKILL or crash without unwinding                         | Not removed      | Not removed       | Not removed                                               | Not removed; residual              |

- **Drop cleanup:** fixtures remove containers and their anonymous volumes; stack helpers order fields so XTDB, Kafka and SeaweedFS containers drop before the shared network owner, and the network is removed after the last container using it drops. A caller-owned named `XtdbVolume` is removed when its last handle drops, after the container mounting it has been removed. Panic unwinding runs `Drop`, so a panicking test still removes containers, anonymous volumes and the stack network; the `stacks` contract test verifies this with a child process.
- **Watchdog decision:** the `watchdog` feature is already enabled in `[workspace.dependencies]` for `testcontainers` and remains enabled. On the first Unix SIGINT, SIGTERM or SIGQUIT the watchdog stops and force-removes registered containers with their anonymous volumes, re-raises the signal and exits. It removes neither testcontainers networks nor named `XtdbVolume` handles because those are released by Rust `Drop`, which does not run on a signal. The `stacks` contract test verifies the SIGTERM behavior, asserts the residual network and named volume, removes them and confirms a clean state.
- **SIGKILL limitation:** SIGKILL cannot be intercepted in-process and leaves containers, anonymous volumes, networks and named volumes behind; scripted evidence for this limitation is recorded in the closing pull request rather than asserted as an automated test. On hosted CI each integration matrix job runs on an ephemeral runner whose Docker state is discarded after the job; see [CI matrix and hosted limits](#ci-matrix-and-hosted-limits). Hosted verification of the new integration targets and full-stack resource fit is tracked by `#163` and is not yet claimed here.
- **Residual cleanup:** resources use these names and labels:
  - containers: `xfeat-pg-<token>`, `xfeat-seaweedfs-data-<token>`, `xfeat-seaweedfs-worm-<token>`, `xfeat-kafka-<token>` and `xfeat-xtdb-<token>`, labelled `xfeat.test.service` and `xfeat.test.instance=<token>`;
  - networks: stack networks `xfeat-stack-net-<token>` and fixture-owned `xfeat-seaweedfs-net-<token>`, `xfeat-kafka-net-<token>` and `xfeat-xtdb-net-<token>`;
  - named volumes: `xfeat-xtdb-data-<token>` created by `XtdbVolume`.

  After a killed local run, inspect and remove leftovers explicitly:

  ```bash
  docker ps -a --filter 'label=xfeat.test.service'
  docker network ls --format '{{.Name}}' | grep -E '^xfeat-(stack|seaweedfs|kafka|xtdb)-net-'
  docker volume ls --filter 'name=xfeat-xtdb-data-'
  ```

  Remove matched containers with `docker rm -f`, then remove the remaining fixture networks matching `^xfeat-(stack|seaweedfs|kafka|xtdb)-net-` with `docker network rm` and `xfeat-xtdb-data-*` volumes with `docker volume rm` once their containers are gone. Confirm no `xfeat.test.instance` containers, fixture networks matching `^xfeat-(stack|seaweedfs|kafka|xtdb)-net-` or `xfeat-xtdb-data-*` volumes remain. This fixture-only network set excludes non-fixture networks such as the dev Compose network `xfeat-dev_default`.

## Image pinning

Every service image reference carries an exact tag plus a `sha256` digest; floating `latest` tags are forbidden. The single source of truth is the `images` module of the `crates/xfeat-test-support/` crate:

- `pgvector/pgvector:1.0.0-pg19@sha256:982950097fbc56a7e66f3e2a064d767c7421bd58cf879d9ea1e4be403e2bb837`
- `ghcr.io/xtdb/xtdb-aws:2.2.1@sha256:2d0dd1d7cf24b98651c323e6cf3d1dfc173edd1bb921e7423cfbeb3ecc3e7d9c`
- `chrislusf/seaweedfs:4.59@sha256:99e4fa17c0e5e449e75faa67957a6216b4c342f9c5ab868474c25d5f028c3aef`
- `apache/kafka:4.4.0@sha256:833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f`

System Compose files under `deploy/` must use the same tags and digests and must not drift from the support crate. When one pin changes, update the `images` module and every affected Compose definition in the same change.

## Ephemeral credentials

Tests generate random ephemeral passwords and S3 keys per run and pass them to fixtures in memory. PostgreSQL integration fixtures apply `crates/xfeat-pg/bootstrap.sql` with generated role passwords and return typed URLs for superuser, owner, app, projector and admin. SeaweedFS fixtures create `xfeat-blobs`, `xfeat-xtdb` and the Object-Locked `xfeat-audit-worm` bucket with generated credentials. XTDB fixtures preserve the `seaweedfs`, `kafka` and `s3worm` network aliases required by the shared configurations.

Integration and system tests do not read `fnox`, do not depend on the dev Compose stack and do not use committed secrets. `fnox` remains the dev secret tooling for `mise run dev:up`. Never put realistic credentials or connection URLs with passwords into tests, fixtures or documentation examples; use placeholders or generated values.

## CI matrix and hosted limits

- The `checks` job on `ubuntu-latest` runs `mise run check`, which covers the unit layer and linters and is Docker-free.
- The `integration` matrix on `ubuntu-latest` runs one ephemeral job per crate or suite with `fail-fast: false`, `timeout-minutes: 60` and `fetch-depth: 0`, invoking `mise run test:integration -- -p <crate>`. Matrix entries are crate names, not `spike:*` task names.
- Hosted-verifiable system suites may join the matrix under their suite names after hosted verification; KVM, gVisor and macOS microVM suites remain manual.
- Standard hosted `ubuntu-latest` provides 4 CPU, 16 GB RAM and 14 GB disk; GitHub Free limits a public repository to 20 concurrent jobs and 6 hours per job. Every integration job must fit the 14 GB disk.
- Linux containers run only on Ubuntu hosted runners. Standard hosted runners do not provide KVM, gVisor or a macOS microVM; see [ADR-0021](../adr/0021-hosted-ci-runners-and-containerized-integration-tests.md) and [deploy/ci/README.md](../../deploy/ci/README.md).
- The CI matrix migration from `spike:*` entries to layer commands is tracked under `#141` and `#163`; do not update the workflow or `deploy/ci/README.md` from this guide alone.

## Anti-patterns

Do not add any of these:

- `#[ignore]` spike targets that are only reachable through a shell harness.
- Private `XFEAT_XFNN_*` environment-variable contracts between tests and scripts.
- Duplicated `wait_*` shell loops for PostgreSQL, SeaweedFS, Kafka or XTDB readiness.
- Shell-exported connection URLs consumed by tests instead of typed fixture values.
- Fixed host ports or fixed container names.
- Tests that require `--test-threads=1`.
- Permanent tests under `mise-tasks/spike/xfNN/test`.
- Floating `latest` image tags or image pins copied into individual tests.

## Spike reports are historical evidence

`docs/spikes/XF-<N>.md` is the historical spike, gate and clearance evidence report. It is not a test harness location, and permanent tests never live under `mise-tasks/spike/xfNN/test`. New tasks add tests to the unit, integration or system layer described above; see [Issue workflow](issue-workflow.md) and [Spike and clearance evidence](../spikes/README.md).

## Related documents

- [ADR-0022: Three-layer test architecture](../adr/0022-three-layer-test-architecture.md)
- [ADR-0021: Hosted CI runners and containerized integration tests](../adr/0021-hosted-ci-runners-and-containerized-integration-tests.md)
- [ADR-0016: Unified DevEx through `mise`, `fnox` and `mise tasks`](../adr/0016-unified-devex-mise-fnox.md)
- [Issue workflow](issue-workflow.md)
- [Spike and clearance evidence](../spikes/README.md)
- [deploy/ci/README.md](../../deploy/ci/README.md)
