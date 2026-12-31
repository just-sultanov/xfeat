# Testing

XFeat uses a three-layer test architecture defined by [ADR-0022](../adr/0022-three-layer-test-architecture.md) and constrained by [ADR-0016](../adr/0016-unified-devex-mise-fnox.md). Tests belong to exactly one layer: unit, integration or system. The layer decides where a test lives, which command runs it and which isolation rules apply.

The command surface described here (`test:unit`, `test:integration`, `test`, `test:system` and `test:system:<suite>`) is established by ADR-0022 and implemented in `mise.toml` and `mise-tasks/` (the shared support crate lives in `crates/xfeat-test-support/`, and the system layer in `crates/xfeat-system-tests/` and `mise-tasks/test/system/`). Discover available tasks with `mise tasks --no-global`. The runtime `mise run check` remains Docker-free and runs only the unit layer.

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
- **Command:** `mise run test:unit` runs `cargo test --locked --workspace --lib --bins`. `mise run rust:test` delegates to `test:unit`, so the definition exists once. `mise run check` and the CI `checks` job run only this layer.

### Integration layer

- **Purpose:** tests against real PostgreSQL 19, XTDB 2.2.1, SeaweedFS 4.59, Kafka 4.4.0 and in-process server and worker boundaries: schema, roles, `FORCE RLS`, signed tenant context, migrations, repositories, BlobStore, WORM audit export, REST and gRPC handlers, projector and reconciler.
- **Location:** normal, non-`#[ignore]` test targets at `crates/<crate>/tests/<feature>.rs`; shared fixtures and stack composition helpers live in `crates/xfeat-test-support/` (`publish = false`).
- **Naming:** use descriptive feature names such as `repository.rs`, `blob_store.rs`, `worm_audit.rs` or `projector.rs`. Do not use `spike.rs`, `spike_concurrency.rs` or task-numbered filenames.
- **Tooling:** `testcontainers-rs` is pinned in `[workspace.dependencies]` with an exact version; in this workspace `testcontainers` has the `watchdog` feature enabled. Fixtures use `GenericImage` with images pinned by exact tag plus `sha256` digest in one module of `xfeat-test-support`, container wait strategies instead of shell loops, and container `exec` for `psql` and `weed`.
- **Command:** `mise run test:integration`, or `mise run test:integration -- -p <crate>` for one crate. The default workspace run excludes `xfeat-system-tests`; system suites are explicit-only.

### System layer

- **Purpose:** cross-process, multi-service and platform-specific suites that cannot run as ordinary `testcontainers` integration tests: the full Compose topology, backup and restore with named volumes and WORM perimeters, browser and WASM UI suites, Linux Kata and gVisor sandboxes, macOS libkrun and krunkit microVMs, and tests that drive Docker directly.
- **Location:** the workspace crate `crates/xfeat-system-tests/` (`publish = false`, workspace metadata and lints, with `xfeat-test-support` as a dev-dependency for shared pin references and fixtures, `xfeat-sandbox` for the Linux sandbox and macOS microVM drivers, `xfeat-secrets` for the Git sandbox signing driver and `xfeat-worker` for the pause/resume driver, and `xfeat-store`/`xfeat-xtdb` (with `chrono` and `ed25519-dalek`) for the backup/restore driver), task scripts under `mise-tasks/test/system/` and test Compose definitions under `deploy/`. Reuse `deploy/docker-compose.dev.yml` only when it is the exact topology; otherwise add a test Compose file.
- **Task layout:** `mise-tasks/test/system/_default` (mode `0755`) maps to the aggregate `mise run test:system` task, and each suite script `mise-tasks/test/system/<suite>` (mode `0755`, for example `smoke`) maps to `mise run test:system:<suite>`. Task scripts start with `#!/usr/bin/env bash` and declare `#MISE description="..."` and `#MISE tags=["test"]`. `mise-tasks/test/system/_lib.sh` (mode `0644`, non-executable) is the shared helper library sourced by suite scripts through its literal path `. mise-tasks/test/system/_lib.sh`, so mise does not expose it as a task. The Docker-free `smoke` suite verifies task discovery and helper failure messages, and the crate's contract tests enforce the layout, metadata and image pins without invoking Docker, mise or the network.
- **Aggregate and explicit-only suites:** `_default` registers hosted-verifiable suites in the explicit `hosted_suites=(smoke)` array and runs each with `mise run "test:system:${suite}"`. It discovers every `test:system:*` task through `mise tasks --no-global --name-only` and prints a notice with the `mise run test:system:<suite>` invocation for any suite not in `hosted_suites`, so explicit-only suites are never silently skipped. When `hosted_suites` is empty it prints a clear message and exits 0.
- **Naming:** suites use explicit names matching their tasks: `smoke`, `sandbox-linux`, `git-sandbox`, `pause-resume`, `backup-restore`, `web` and `macos-microvm`. Later suites are discovered as explicit-only until they are registered in `hosted_suites`.
- **Prerequisites and helpers:** suite scripts check platform and tool prerequisites up front with `_lib.sh` helpers: `xfeat_system_error`, `xfeat_system_require_command <command>`, `xfeat_system_require_os <os> [arch|any]`, `xfeat_system_require_device <path>`, `xfeat_system_require_docker` and `xfeat_system_require_docker_compose`. `xfeat_system_error` writes diagnostics to stderr and does not exit; the prerequisite helpers call it and return nonzero, and a suite script that calls them directly stops on failure under `set -euo pipefail`. `xfeat_system_image <postgres|xtdb|seaweedfs|kafka>` returns the exact pinned image reference from `xfeat-test-support` (`images::ALL`), and the crate contract test requires `_lib.sh` to contain every exact reference; never hardcode image pins in suite scripts. Ephemeral names and credentials come from `xfeat_system_token` (16 lowercase hex characters), `xfeat_system_secret` (48 lowercase hex characters) and `xfeat_system_random_hex [bytes]`.
- **Isolation and cleanup:** each suite brings up and tears down everything it needs; it does not depend on an already-running `mise run dev:up` stack, `fnox` or committed secrets, and does not accept a private `XFEAT_XFNN_*` caller environment contract. Trap `EXIT` to run cleanup on both success and failure: run `docker compose down -v --remove-orphans` for Compose projects and remove any containers, networks, volumes, background processes and temporary work directories the suite created. Prefix resources uniquely as `xfeat-system-<suite>-<token>` and place transient work directories under `target/system-tests/<suite>-<token>`; use Docker-assigned `127.0.0.1` host ports rather than fixed container names or fixed host ports so concurrent suites do not collide. Bash provisioning is allowed where orchestration, privileged devices, host binaries or browser automation require it.
- **Command:** `mise run test:system` for hosted-verifiable suites, and `mise run test:system:<suite>` for one suite. Both `mise run test:system` and `mise run test:system:smoke` are Docker-free; suites that need Docker check it through `xfeat_system_require_docker` or `xfeat_system_require_docker_compose` and fail clearly when it is unavailable. System suites are explicit-only and are excluded from the default `mise run test:integration` and `mise run test` workspace runs; invoke a suite with `mise run test:system:<suite>`.

### Choosing a layer

- Use **unit** when the behavior can be exercised in-process with fakes and no external service.
- Use **integration** when the behavior needs a real service protocol or database and fits in one `cargo test` binary with container fixtures.
- Use **system** when the behavior needs multiple cooperating processes or a complete Compose topology, browser automation, privileged devices, host volumes or a VM.
- If a test could be unit or integration, prefer unit. If it could be integration or system, prefer integration unless the topology itself is under test.

## Commands and argument forwarding

| Command                                   | Effect                                                                                                                                           |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `mise run test:unit`                      | `cargo test --locked --workspace --lib --bins`                                                                                                   |
| `mise run test:integration`               | Integration targets across the workspace except `xfeat-system-tests` (`cargo test --workspace --exclude xfeat-system-tests --locked --test '*'`) |
| `mise run test:integration -- -p <crate>` | Integration targets for one crate; forwarded to `cargo test`                                                                                     |
| `mise run test`                           | Unit layer followed by integration layer; system suites are not included                                                                         |
| `mise run test:system`                    | Hosted-verifiable system suites registered in `hosted_suites`                                                                                    |
| `mise run test:system:<suite>`            | One named system suite, for example `mise run test:system:smoke`                                                                                 |

`mise run test:integration` forwards arguments to cargo so `mise run test:integration -- -p <crate>` works. Without a package selector the script passes `--workspace --exclude xfeat-system-tests` to cargo; when a package selector (`-p`/`--package`, including `--package=<crate>`) is present it passes the forwarded arguments as given and omits `--workspace`/`--exclude`, because cargo rejects that combination. Put cargo filters and flags after `--`; do not pass them before it. System suites remain explicit-only and are not built or run by the default integration command.

Integration and system file tasks under `mise-tasks/` are discovered by mise; use `mise tasks --no-global` to list the tasks available in the current checkout. `mise run check` remains the Docker-free check command for the unit layer.

## How to add a test

### Add a unit test

1. Put a `#[cfg(test)] mod tests` block in the module under `crates/<crate>/src/**`, or add a pure target `crates/<crate>/tests/<feature>.rs` if it needs no external service.
2. Use descriptive behavior names and independent expected values.
3. Avoid Docker, network calls, `#[ignore]` and `XFEAT_*` environment variables.
4. Run `mise run test:unit`.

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

1. Decide whether `deploy/docker-compose.dev.yml` is the exact topology. If not, add a test Compose file under `deploy/` named `*compose*.yml` or `*compose*.yaml`. Every `image:` value must be an exact tag plus `sha256:` digest with no `latest`; shared image repositories must match the `xfeat-test-support` `images::ALL` pins exactly, and non-shared images must still be tag-plus-digest pinned. The contract test scans `deploy/**/*compose*.yml` and `deploy/**/*compose*.yaml` and excludes non-Compose YAML such as `deploy/xtdb/config.yaml`.
2. Put Rust fixtures or drivers in `crates/xfeat-system-tests/` (`publish = false`, dev-dependency on `xfeat-test-support` for shared pins and fixtures, `xfeat-sandbox` for the Linux sandbox and macOS microVM tests, `xfeat-secrets` for the Git sandbox signing driver, `xfeat-worker` for the pause/resume driver, and `xfeat-store`/`xfeat-xtdb` (with `chrono` and `ed25519-dalek`) for the backup/restore driver); keep the crate's contract tests Docker-free and do not add production or runtime behavior there.
3. Add an executable suite script at `mise-tasks/test/system/<suite>` (mode `0755`) with `#!/usr/bin/env bash`, `#MISE description="..."` and `#MISE tags=["test"]`, `set -euo pipefail`, and a `cd` to the repository root. Source the helper library through its literal path `. mise-tasks/test/system/_lib.sh`; do not add another file under `mise-tasks/test/system/` because every non-`_lib.sh` file is checked as a task script.
4. Check prerequisites first with the `_lib.sh` helpers so unsupported hosts fail with a clear message. Generate unique resource names and work directories with `xfeat_system_token` (`xfeat-system-<suite>-<token>` and `target/system-tests/<suite>-<token>`), generate ephemeral secrets with `xfeat_system_secret` or `xfeat_system_random_hex`, resolve image references with `xfeat_system_image`, and let Docker assign dynamic `127.0.0.1` host ports. Never use fixed container names or fixed host ports, and never depend on `dev:up`, `fnox` or `XFEAT_XFNN_*` variables.
5. Trap `EXIT` to clean up on both success and failure: run `docker compose down -v --remove-orphans` for Compose projects and remove any containers, networks, volumes, processes and work directories the suite created.
6. Expose the suite as `mise run test:system:<suite>`. Other suites are explicit-only until you add the suite to `hosted_suites=(smoke)` in `mise-tasks/test/system/_default`; the aggregate task then runs it and reports unregistered suites with a `mise run test:system:<suite>` notice. Add the suite to the hosted CI matrix only after it has been verified on hosted runners.
7. Run `mise run test:system:<suite>` on a supported host. For the Docker-free contract smoke, run `mise run test:system:smoke`; the Rust contract tests run under `mise run test:unit`.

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
- **SIGKILL limitation:** SIGKILL cannot be intercepted in-process and leaves containers, anonymous volumes, networks and named volumes behind; scripted evidence for this limitation is recorded in the closing pull request rather than asserted as an automated test. On hosted CI each integration matrix job runs on an ephemeral runner whose Docker state is discarded after the job; see [CI matrix and hosted limits](#ci-matrix-and-hosted-limits). Hosted verification of the integration targets and full-stack resource fit was recorded under `#163` in hosted CI run `53015673545` (13 of 13 jobs successful, including all seven integration matrix jobs and the hosted-verifiable `test:system:smoke` suite); manual system suites remain unverified on hosted runners.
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

System suite scripts under `mise-tasks/test/system/` must consume pins through `xfeat_system_image <postgres|xtdb|seaweedfs|kafka>` from `_lib.sh`, which carries every exact reference from `images::ALL`. The `crates/xfeat-system-tests/` contract test checks that `_lib.sh` contains every exact `images::ALL` reference, that any system task line mentioning a shared image repository contains the exact pinned reference, and that every `image:` value in `deploy/**/*compose*.yml` and `deploy/**/*compose*.yaml` is an exact tag plus a 64-character lowercase `sha256` digest without `latest`, with shared repositories equal to the `images::ALL` entries. Non-shared Compose images, such as Keycloak and Caddy in `deploy/docker-compose.dev.yml`, are still validated for tag-plus-digest pinning. `deploy/xtdb/config.yaml` is not a Compose file and is not part of the image scan. Run `mise run test:unit` to run the contract without Docker. When one pin changes, update the `images` module, `_lib.sh` and every affected Compose definition in the same change.

## Ephemeral credentials

Tests generate random ephemeral passwords and S3 keys per run and pass them to fixtures in memory. PostgreSQL integration fixtures apply `crates/xfeat-pg/bootstrap.sql` with generated role passwords and return typed URLs for superuser, owner, app, projector and admin. SeaweedFS fixtures create `xfeat-blobs`, `xfeat-xtdb` and the Object-Locked `xfeat-audit-worm` bucket with generated credentials. XTDB fixtures preserve the `seaweedfs`, `kafka` and `s3worm` network aliases required by the shared configurations.

System suites generate ephemeral tokens, secrets and unique resource names at runtime with the `_lib.sh` helpers (`xfeat_system_token`, `xfeat_system_secret`, `xfeat_system_random_hex`) and do not print generated secrets in diagnostics or logs. Integration and system tests do not read `fnox`, do not depend on the dev Compose stack and do not use committed secrets. `fnox` remains the dev secret tooling for `mise run dev:up`. Never put realistic credentials or connection URLs with passwords into tests, fixtures or documentation examples; use placeholders or generated values.

## CI matrix and hosted limits

- The `checks` job on `ubuntu-latest` runs `mise run check`, which covers the unit layer and linters and is Docker-free.
- The `integration` matrix on `ubuntu-latest` runs one ephemeral job per crate or suite with `fail-fast: false`, `timeout-minutes: 60` and `fetch-depth: 0`, invoking `mise run test:integration -- -p <crate>`. Matrix entries are crate names, not `spike:*` task names.
- Hosted-verifiable system suites listed in `hosted_suites` may join the matrix under their suite names after hosted verification; KVM, gVisor and macOS microVM suites remain manual.
- Standard hosted `ubuntu-latest` provides 4 CPU, 16 GB RAM and 14 GB disk; GitHub Free limits a public repository to 20 concurrent jobs and 6 hours per job. Every integration job must fit the 14 GB disk.
- Linux containers run only on Ubuntu hosted runners. Standard hosted runners do not provide KVM, gVisor or a macOS microVM; see [ADR-0021](../adr/0021-hosted-ci-runners-and-containerized-integration-tests.md) and [deploy/ci/README.md](../../deploy/ci/README.md).
- The CI matrix in `.github/workflows/ci.yml` uses layer commands and is documented in [deploy/ci/README.md](../../deploy/ci/README.md); keep the workflow, `deploy/ci/README.md` and this guide in sync and update them together when a hosted-verifiable suite or matrix entry changes.

## Anti-patterns

Do not add any of these:

- `#[ignore]` targets that are only reachable through a shell harness; the legacy spike harness has been removed.
- Private `XFEAT_XFNN_*` environment-variable contracts between tests and scripts.
- Duplicated `wait_*` shell loops for PostgreSQL, SeaweedFS, Kafka or XTDB readiness.
- Shell-exported connection URLs consumed by tests instead of typed fixture values.
- Fixed host ports or fixed container names.
- System suites that depend on an already-running `mise run dev:up` stack, read `fnox` or accept caller-exported private environment variables.
- Unit or integration tests that require `--test-threads=1` to work around shared-stack, fixture or fixed-port/container-name collisions; Layer 3 guest-internal harnesses and single filtered guest runs may serialize where the isolated guest environment requires it, with the reason documented.
- Permanent tests under a spike shell-harness task directory; the legacy `mise-tasks/spike/` harness has been removed.
- Floating `latest` image tags or image pins copied into individual tests.

## Spike reports are historical evidence

`docs/spikes/XF-<N>.md` is the historical spike, gate and clearance evidence report. It is not a test harness location, and permanent tests never live under a spike task directory; the legacy `mise-tasks/spike/` harness has been removed. New tasks add tests to the unit, integration or system layer described above; see [Issue workflow](issue-workflow.md) and [Spike and clearance evidence](../spikes/README.md).

## Related documents

- [ADR-0022: Three-layer test architecture](../adr/0022-three-layer-test-architecture.md)
- [ADR-0021: Hosted CI runners and containerized integration tests](../adr/0021-hosted-ci-runners-and-containerized-integration-tests.md)
- [ADR-0016: Unified DevEx through `mise`, `fnox` and `mise tasks`](../adr/0016-unified-devex-mise-fnox.md)
- [Issue workflow](issue-workflow.md)
- [Spike and clearance evidence](../spikes/README.md)
- [deploy/ci/README.md](../../deploy/ci/README.md)
