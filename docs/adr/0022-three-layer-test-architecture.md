# ADR-0022: Three-layer test architecture

- Status: Accepted
- Date: 2026-12-31
- Deciders: XFeat architecture (CI migration)

## Context

Container-backed tests grew out of the Block 0 spikes. Each spike added a bespoke bash harness at `mise-tasks/spike/xfNN/test`, `#[ignore]`-guarded tests under `crates/*/tests/`, a private `XFEAT_XFNN_*` environment-variable protocol, copied `wait_*` and bootstrap blocks, fixed container names and fixed host ports. There are 16 harness tasks under `mise-tasks/spike/` (about 2,300 lines of shell), and the hosted CI integration matrix enumerates `spike:*` task IDs. Several harnesses depend on `fnox` dev secrets; there is no shared workspace test-support crate; test targets carry `spike*` filenames and are hidden from normal `cargo test` discovery.

The temporary harness became the de facto integration test format even though `mise run rust:test` runs only `--lib --bins`. PostgreSQL startup, readiness waits, credential generation, `bootstrap.sql` application and URL export are duplicated across scripts, XTDB/Kafka/SeaweedFS setup is duplicated across several spike scripts, and fixed names and host ports make parallel local runs collide. ADR-0021 already allows `testcontainers-rs` and Docker-based tests on hosted `ubuntu-latest`, but the repository has no permanent test convention. The spike reports in `docs/spikes/XF-<N>.md` remain valid historical evidence; the problem is using the spike harness as the permanent test format.

## Decision

Adopt one three-layer test architecture for the workspace, preserve the single `mise` command surface required by ADR-0016, and retire the spike harness as the test format.

The five command forms below are the target command surface established by this ADR. They are added to `mise.toml` and `mise-tasks/` by the `#141` migration tasks (for example `#149`); until then `mise tasks --no-global` is the source of truth for currently available tasks. The support crates described here are likewise planned crates created by that migration.

### Layer 1 — Unit

- **Purpose:** pure logic, parsing, validation, state machines, in-process fakes and contract checks that need no external service, Docker, network or host process.
- **Location:** `#[cfg(test)]` modules in `crates/<crate>/src/**`, plus pure in-process test targets under `crates/<crate>/tests/<feature>.rs` only when they need no external service.
- **Rules:** deterministic, fast, no Docker, no network, no `#[ignore]` and no `XFEAT_*` environment contract.
- **Command:** `mise run test:unit` runs `cargo test --locked --workspace --lib --bins`. `mise run rust:test` either delegates to `test:unit` or is replaced everywhere; two divergent definitions are not kept. `mise run check` and the CI `checks` job run only this layer and stay Docker-free.

### Layer 2 — Integration

- **Purpose:** tests against real PostgreSQL 19 (`pgvector/pgvector:1.0.0-pg19`), XTDB 2.2.1, SeaweedFS 4.59, Kafka 4.4.0 and in-process server/worker boundaries: schema, roles, `FORCE RLS`, signed tenant context, migrations, repositories, BlobStore, WORM audit exporter, REST/gRPC handlers, projector and reconciler.
- **Location:** normal, non-`#[ignore]` test targets `crates/<crate>/tests/<feature>.rs`, with shared fixtures in the planned workspace crate `crates/xfeat-test-support/` (`publish = false`).
- **Tooling:** `testcontainers-rs` is pinned in `[workspace.dependencies]` at an exact version once its MSRV (Rust 1.100.1), license and advisory policy are verified during migration; no version or verification is assumed by this ADR. Integration fixtures use `GenericImage` with tags and `sha256` digests pinned in one module of `xfeat-test-support`. Readiness uses container wait strategies (`WaitFor::Healthcheck`, `StdOutMessage`, `Http` or an explicit readiness probe) instead of shell loops; `psql` and `weed` operations run through container `exec`. Host ports are dynamic, container names and labels are unique, and Drop plus watchdog cleanup remove containers, networks and volumes on success, panic and timeout.
- **Isolation:** one container stack per test binary via `OnceLock` or `tokio::sync::OnceCell`; a fresh database or schema per test; unique UUIDv7 tenant/organization identifiers. Tests must not require `--test-threads=1` or fixed host ports.
- **Credentials:** random ephemeral passwords and S3 keys are generated per run; integration tests do not read `fnox` or committed secrets. `fnox` remains for the dev Compose stack only.
- **Support crate responsibilities:**
  - `images`: single source of image references and digests for `pgvector/pgvector:1.0.0-pg19@sha256:982950097fbc56a7e66f3e2a064d767c7421bd58cf879d9ea1e4be403e2bb837`, `ghcr.io/xtdb/xtdb-aws:2.2.1@sha256:2d0dd1d7cf24b98651c323e6cf3d1dfc173edd1bb921e7423cfbeb3ecc3e7d9c`, `chrislusf/seaweedfs:4.59@sha256:99e4fa17c0e5e449e75faa67957a6216b4c342f9c5ab868474c25d5f028c3aef` and `apache/kafka:4.4.0@sha256:833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f`.
  - `postgres`: start PostgreSQL, wait for `SELECT 1` over TCP (the entrypoint temporary server listens on the Unix socket only), apply `crates/xfeat-pg/bootstrap.sql` as superuser with generated role passwords, return typed URLs for superuser, owner, app, projector and admin, and provide a helper for an isolated database or schema per test.
  - `seaweedfs`: start data and WORM instances, wait for the S3 gateway HTTP 403 readiness check, create `xfeat-blobs`, `xfeat-xtdb` and the Object-Locked `xfeat-audit-worm` bucket, and return endpoints with generated credentials.
  - `kafka`: start the pinned single-node broker/controller and wait via `kafka-broker-api-versions.sh`.
  - `xtdb`: start XTDB in `Local` or `KafkaS3` mode with shared fixture configurations, wait for the `Node started` log and the pgwire port, preserve the `seaweedfs`, `kafka` and `s3worm` network aliases required by those configurations, and return pgwire and health endpoints.
  - Stack composition helpers for the common topologies: PostgreSQL only, PostgreSQL with XTDB `Local`, and PostgreSQL with XTDB `KafkaS3`, Kafka and two SeaweedFS perimeters.
- **Command:** `mise run test:integration` runs `cargo test --locked --test '*' "$@"` and forwards arguments so `mise run test:integration -- -p <crate>` runs one crate. The task script never combines `--workspace` with `-p`. A `mise run test` convenience task runs unit and integration tests.
- **CI:** an `integration` matrix on hosted `ubuntu-latest`, one ephemeral job per crate or suite with `fail-fast: false`, `timeout-minutes: 60`, `fetch-depth: 0`, running `mise run test:integration -- -p <crate>`. Matrix entries are crate names (`xfeat-pg`, `xfeat-xtdb`, `xfeat-store`, `xfeat-server`, and so on), not `spike:xfNN` task names. Each job must fit the 14 GB hosted disk.

### Layer 3 — System

- **Purpose:** cross-process, multi-service and platform-specific suites that cannot run as ordinary `testcontainers` integration tests: the full Compose topology (PostgreSQL, SeaweedFS, Kafka, XTDB, Keycloak, Caddy), backup/restore with named volumes and WORM perimeters, browser/WASM UI with Playwright and Caddy, Linux Kata/gVisor sandboxes, macOS libkrun/krunkit microVM, and suites that drive Docker directly from a test.
- **Location:** the planned workspace crate `crates/xfeat-system-tests/` (`publish = false`) for Rust system tests and fixtures, task scripts under `mise-tasks/test/system/`, and Compose definitions under `deploy/`. `deploy/docker-compose.dev.yml` is reused only when it is the exact topology; otherwise a test Compose file is added. Image references stay digest-pinned and must not drift from the pins in `xfeat-test-support`.
- **Commands:** `mise run test:system` runs the hosted-verifiable system suites. Each platform-specific suite has an explicit task: `mise run test:system:sandbox-linux`, `mise run test:system:git-sandbox`, `mise run test:system:pause-resume`, `mise run test:system:backup-restore`, `mise run test:system:web` and `mise run test:system:macos-microvm`. Each platform-gated task checks prerequisites up front and fails with a clear message when the host cannot run it.
- **Rules:** scripts clean up with an EXIT trap running `docker compose down -v` on both success and failure; container names and host ports are not fixed and must not collide across concurrent suites. Bash provisioning is allowed where Docker orchestration, privileged devices, host binaries or browser automation require it, but it lives under `mise-tasks/test/system/` with `test:system:*` task names. A system test must not depend on an already-running `dev:up` stack unless the task explicitly brings up and tears down what it needs.
- **CI:** only hosted-verifiable system suites join the CI matrix, under suite names; KVM/gVisor and macOS microVM suites remain manual as recorded in `deploy/ci/README.md` and ADR-0021.

### Cross-cutting rules

- Permanent tests never live in `mise-tasks/spike/xfNN/test` and are never guarded by `#[ignore]` just to reach a shell harness.
- `docs/spikes/XF-<N>.md` remains the historical spike, gate and clearance evidence report; it is not a test harness location.
- The operational guide is `docs/process/testing.md`.
- One `mise` command surface per ADR-0016: layer commands and `test:system:<suite>` tasks are defined only through `mise.toml` and `mise-tasks/`, with no `Makefile`, `justfile` or other task runner.

## Consequences

- Tests become discoverable by normal `cargo test`, parallel-safe locally and in CI, and organized by crate feature rather than by task number.
- Typed fixture configuration replaces shell-exported connection URLs and private `XFEAT_XFNN_*` contracts; ephemeral credentials generated per run remove the `fnox` dependency from integration tests while `fnox` continues to serve the dev Compose stack.
- One image-pin source in `xfeat-test-support` prevents tag and digest drift between integration fixtures and system Compose files.
- Hosted runner limits still apply: `ubuntu-latest` provides 4 CPU, 16 GB RAM and 14 GB disk, jobs are bounded by the 60-minute integration timeout and the 20 concurrent job / 6-hour account limits, Linux containers run only on Ubuntu, and hosted runners do not provide KVM, gVisor or a macOS microVM. Suites exceeding those limits stay manual.
- Migration obligations are tracked under `#141`: adding `xfeat-test-support` and pinned `testcontainers-rs`, adding the `test:*` command surface, migrating every spike harness to the correct layer, updating the CI matrix under `#163`, removing the spike harness under `#164`, and keeping `mise run check` Docker-free.
- `cargo-nextest` is out of scope; `cargo test` remains the runner.

## References

- ADR-0016 (Unified DevEx through `mise`, `fnox` and `mise tasks`)
- ADR-0021 (Hosted CI runners and containerized integration tests)
- [docs/process/testing.md](../process/testing.md)
- [docs/spikes/README.md](../spikes/README.md)
- [deploy/ci/README.md](../../deploy/ci/README.md)
- [.github/workflows/ci.yml](../../.github/workflows/ci.yml)
