# XF-1 — Repository bootstrap spike and R7-BRAND-01 clearance

## Question and gate

- Issue: [#1](https://github.com/just-sultanov/xfeat/issues/1) (`XF-1`).
- Gate: Block 0 start gate; this task blocks Block 1 (`XF-15` and later) until every DoD item is verified.
- Owning revision-7 control: `R7-BRAND-01` (name, domain and package namespace clearance).
- DoD items covered here:
  - `mise install && mise run check && mise run typos:lint && mise run dev:up` passes from a clean working tree;
  - all six dev services pass healthchecks;
  - `/dev/kvm`, `kata-runtime` and `runsc` are confirmed on a KVM-capable runner (deferred: no KVM-capable runner is registered and hosted CI does not guarantee KVM/Kata/gVisor prerequisites — see Outcome);
  - brand/domain/package clearance has a documented outcome (package and domain ownership confirmed; formal trademark clearance deferred by the project owner on 2026-12-27 — see Clearance records).

## Environment

- Check date: 2026-12-27.
- Base commit: `952867d` (`main` at task start; XF-1 configuration is on branch `xf-1-bootstrap` in the same change as this record).
- Local environment: macOS 27.3.0 arm64 (`Darwin`), Docker `29.10.2` (linux/aarch64 VM), Docker Compose `v5.8.1`.
- `mise` `2026.12.19 macos-arm64`; `fnox` `1.55.0`.

Toolchains pinned in `mise.toml` and `rust-toolchain.toml`:

| Tool                                | Pin                  | Verified version                                                                               |
| ----------------------------------- | -------------------- | ---------------------------------------------------------------------------------------------- |
| Rust stable                         | `1.100.1`            | `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`                 |
| Rust nightly (for `xfeat-web` WASM) | `nightly-2026-12-20` | `rustc 1.103.0-nightly (1e69bab43 2026-12-19)`, `cargo 1.103.0-nightly (27b02cce6 2026-12-18)` |
| Zig                                 | `0.17.1`             | `0.17.1`                                                                                       |
| `wasm-opt` (Binaryen)               | `133`                | `wasm-opt version 133`                                                                         |
| `protoc`                            | `37.1`               | `libprotoc 37.1`                                                                               |
| `sqlx-cli`                          | `0.9.1`              | `sqlx-cli 0.9.1`                                                                               |
| `cargo-deny`                        | `0.22.3`             | `cargo-deny 0.22.3`                                                                            |
| `fnox`                              | `1.55.0`             | `fnox 1.55.0`                                                                                  |

Dev stack images (`deploy/docker-compose.dev.yml`), pinned by tag and digest:

| Service                                        | Image                              | Digest                                                                    |
| ---------------------------------------------- | ---------------------------------- | ------------------------------------------------------------------------- |
| XTDB (`xtdb-aws`, includes Kafka + S3 modules) | `ghcr.io/xtdb/xtdb-aws:2.2.1`      | `sha256:2d0dd1d7cf24b98651c323e6cf3d1dfc173edd1bb921e7423cfbeb3ecc3e7d9c` |
| PostgreSQL 19 + pgvector 1.0                   | `pgvector/pgvector:1.0.0-pg19`     | `sha256:982950097fbc56a7e66f3e2a064d767c7421bd58cf879d9ea1e4be403e2bb837` |
| SeaweedFS 4.59                                 | `chrislusf/seaweedfs:4.59`         | `sha256:99e4fa17c0e5e449e75faa67957a6216b4c342f9c5ab868474c25d5f028c3aef` |
| Apache Kafka (KRaft)                           | `apache/kafka:4.4.0`               | `sha256:833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f` |
| Keycloak                                       | `quay.io/keycloak/keycloak:26.8.4` | `sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165` |
| Caddy                                          | `library/caddy:2.11.9`             | `sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7` |

Notes:

- SeaweedFS upstream publishes release tag `4.59` (2026-12-21); there is no `4.59.0` release or image tag. The image binary reports `version 30GB 4.59 60e76eee9 linux arm64`.
- XTDB uses the `xtdb-aws` variant because the standalone image does not include the Kafka log module; the custom `deploy/xtdb/config.yaml` wires the Kafka source/replica topics and the SeaweedFS `xfeat-xtdb` S3 bucket.
- The XTDB image's bundled `wget --spider` healthcheck returns wget exit code 8 against the Jetty health endpoint; Compose overrides it with a GET to `/healthz/ready`.

## Reproduction

From the repository root (requires Docker/Compose; `fnox` defaults are local-only throwaway values):

```bash
mise install
mise run check
mise run typos:lint
mise run dev:up
mise run dev:health
mise run dev:down
```

Additional verification commands:

```bash
# Naming lint negative test: add one forbidden token from docs/glossary.md §5.1.5 in an untracked file
# then run `mise run typos:lint` (exits 1), delete the file and run it again (exits 0).

# Service versions and extensions
docker compose -f deploy/docker-compose.dev.yml exec -T postgres \
  psql -U xfeat -d xfeat -tAc "SELECT version(); SELECT extname || '=' || extversion FROM pg_extension WHERE extname='vector';"
docker compose -f deploy/docker-compose.dev.yml exec -T kafka \
  /opt/kafka/bin/kafka-topics.sh --bootstrap-server kafka:9092 --list
docker compose -f deploy/docker-compose.dev.yml exec -T seaweedfs \
  /usr/bin/weed shell -master=127.0.0.1:9333 <<<'s3.bucket.list'
curl -sSI http://127.0.0.1:8080/healthz
```

Wrap the `docker compose` commands with `fnox exec --` so the dev variables resolve.

## Evidence

### Toolchain and lint

`mise install` installed the six missing pinned tools (`rust@nightly-2026-12-20`, `zig@0.17.1`, `protoc@37.1`, `cargo:sqlx-cli@0.9.1`, `cargo-deny@0.22.3`, `aqua:WebAssembly/binaryen@133`) and finished with `74/74 · installed 6 tools`.

`mise run check`:

```text
check: rustc 1.100.1
check: Cargo workspace manifest valid
check: fnox config and dev Compose model valid
check: ok
```

`fnox check --all` also passes from an isolated directory with no parent/global `fnox.toml` (5 dev secrets, 1 `plain` provider), matching a clean CI runner.

`mise run typos:lint` (which runs `typos --force-exclude .`) exited 0 with no diagnostics.

The negative probe with one forbidden token from `docs/glossary.md §5.1.5` failed with exit code 1 and named the file/line; after removing the probe the task passed again. `Cargo.toml` declares `[workspace.lints.clippy] unwrap_used = "deny"` and `expect_used = "deny"`.

### Clean sequence

`mise install && mise run check && mise run typos:lint && mise run dev:up` exited 0 with all named volumes removed beforehand (`docker compose down` + `docker volume rm`).

The final health task printed:

```text
caddy=healthy
kafka=healthy
keycloak=healthy
postgres=healthy
seaweedfs=healthy
xtdb=healthy
dev:health: ok
```

The six services and buckets were created on the first start (`xfeat-blobs`, `xfeat-xtdb`, `xfeat-audit-worm`).

### Runtime checks

- PostgreSQL: `PostgreSQL 19.0 (Debian 19.0-2.pgdg13+1) on aarch64-unknown-linux-gnu`; `vector=1.0.0`.
- XTDB: `/healthz/ready` returned HTTP 200; Kafka topics `xtdb-log` and `xtdb-log-replica` exist; the `xfeat-xtdb` bucket exists for the object store (blocks flush later at the indexer interval).
- Caddy `/healthz`: HTTP 200 with `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`, `X-Content-Type-Options: nosniff`.
- Keycloak management `/health/ready` returned HTTP 200.
- SeaweedFS `s3.bucket.list` showed `xfeat-audit-worm`, `xfeat-blobs`, `xfeat-xtdb`.

### CI pipeline

Updated 2026-12-29: the workflow was migrated from self-hosted runner jobs to standard GitHub-hosted runners with a containerized integration matrix (ADR-0021). Updated 2026-12-31 (`XF-163`): the matrix now uses the three-layer test commands (ADR-0022).

`.github/workflows/ci.yml` defines:

- `changes` — hosted `ubuntu-latest`: computes whether dev-stack paths changed;
- `checks` — hosted `ubuntu-latest`: `mise run check` (Docker-free unit layer and linters);
- `compose` — hosted `ubuntu-latest`, gated on `changes` (`dev_stack == 'true'`, so dev-stack paths or `.github/workflows/ci.yml` changes; manual `workflow_dispatch` always runs it): `mise run dev:up`, then `mise run dev:down`; kept for dev-stack health independent of the self-contained test fixtures;
- `macos-platform` — hosted `macos-latest`: `mise run ci:platform-check`;
- `windows-platform` — hosted `windows-latest`: `mise run ci:platform-check` (shell `bash`);
- `integration` — hosted `ubuntu-latest` matrix with `fail-fast: false`, `timeout-minutes: 60`, `fetch-depth: 0`, one ephemeral job per crate: `test:integration -- -p xfeat-test-support`, `test:integration -- -p xfeat-pg`, `test:integration -- -p xfeat-xtdb`, `test:integration -- -p xfeat-store`, `test:integration -- -p xfeat-secrets`, `test:integration -- -p xfeat-git`, `test:integration -- -p xfeat-server`;
- `system` — hosted `ubuntu-latest` matrix with `fail-fast: false`, `timeout-minutes: 60`, `fetch-depth: 0`, one ephemeral job running the hosted-verifiable suite `test:system:smoke` (registered in `hosted_suites`).

The six explicit system suites stay out of hosted CI: `test:system:sandbox-linux` and `test:system:git-sandbox` need KVM/gVisor and Kata devices; `test:system:pause-resume` requires Linux x86_64, Docker and rootless user namespaces for gVisor `runsc` and is not verified on hosted `ubuntu-latest`; `test:system:backup-restore` uses direct `docker run` for five containers and seven named volumes to exercise the WORM restore path and requires at least 5 GiB free disk, not verified on hosted `ubuntu-latest` within the 14 GB/60-minute limits; `test:system:web` is Docker-free but needs macOS (`Darwin`), Playwright browsers, Caddy, `brotli`, nightly Rust/WASM tools and a GUI/GPU session, unverified on hosted macOS; and `test:system:macos-microvm` needs macOS arm64 `krunkit` with nested virtualization. The aggregate `mise run test:system` runs only hosted-verifiable suites registered in `hosted_suites` (currently `smoke`) and prints explicit-only notices for the others.

The former gated self-hosted jobs (`kvm-sandbox`, `macos-runner`, `windows-runner`) and the `XFEAT_SELF_HOSTED_RUNNERS` variable were removed; no self-hosted runner pool is configured. KVM/Kata/gVisor prerequisites are not part of hosted CI: standard GitHub-hosted Ubuntu runners do not officially support nested virtualization (experimental) and do not guarantee privileged devices, `/dev/vhost-vsock`, `/dev/fuse`, host `containerd`/`ctr`, `--shm-size=4g` and stable KVM. `mise run ci:kvm-check` remains a manual prerequisite check for a future KVM-capable runner (dedicated or bare-metal), and the `XF-30` gate ("3 consecutive runs in CI with a KVM runner") stays open. Runner capabilities, limits and the excluded harnesses are documented in `deploy/ci/README.md` and ADR-0021. All build/test steps go through `mise` tasks; no `Makefile`/`justfile` exists. Hosted verification of the new integration and system jobs was recorded under `#163` in hosted CI run `53015673545` (13 of 13 jobs successful, including the seven integration matrix jobs and `test:system:smoke`); manual system suites remain unverified on hosted runners.

## Outcome

**Go with deferred verification (project owner decision, 2026-12-27).**

Proven in this environment:

- exact toolchain pins and workspace lint configuration are applied;
- naming lint passes on the repository and fails on a forbidden-token probe;
- the pinned six-service dev stack comes up clean and all healthchecks, buckets and COOP/COEP headers pass;
- the hosted CI workflow, `ci:platform-check`/`ci:kvm-check` tasks and runner capacity documentation exist;
- crates.io `xfeat` ownership and `xfeat.net`/`xfeat.ru` ownership are confirmed (see Clearance records).

The project owner accepted merging `XF-1` with the following verification deferred (not required for closing `XF-1`):

- **KVM CI runner:** no KVM-capable runner with `/dev/kvm` is registered yet. Standard GitHub-hosted Ubuntu runners do not officially support nested virtualization (experimental); `/dev/kvm` may appear experimentally, but Kata/gVisor require privileged access, `/dev/vhost-vsock`, `/dev/fuse`, host `containerd`/`ctr`, `--shm-size=4g` and stable KVM, which hosted runners do not guarantee. Therefore `/dev/kvm`, `kata-runtime` and `runsc` on a KVM-capable runner (dedicated or bare-metal) remain `[REQUIRES VERIFICATION]`. `mise run ci:kvm-check` remains a manual check for a future KVM-capable runner; hosted CI does not close the `XF-30` gate ("3 consecutive runs in CI with a KVM runner"). This must be verified before sandbox tests and `XF-30`.
- **R7-BRAND-01 clearance:** formal trademark clearance in target jurisdictions/classes by a specialist is deferred for now by the project owner. Package/domain ownership is confirmed; keep `XFeat` as the working name, and complete clearance (or rename/restrict usage) before public launch / `XF-59`.

## Clearance records

### R7-BRAND-01 — check date 2026-12-27

- Owner of this check: repository owner `just-sultanov` (Ilshat Sultanov); legal/trademark specialist opinion: deferred by the project owner on 2026-12-27 for now (remains required before public launch / `XF-59`).
- crates.io package `xfeat`: **owned** by user `just-sultanov` (`https://crates.io/api/v1/crates/xfeat/owners`), version `0.6.0` is published as the XFeat placeholder with `MIT OR Apache-2.0`, published 2026-12-27T18:21:15Z. Publishability/ownership confirmed; no reservation action remains.
- Domains:
  - `xfeat.net`: registered 2026-11-18T09:10:51Z, expires 2027-11-18, registrar REG.RU LLC (IANA 1606), status `client transfer prohibited`; RDAP `https://rdap.verisign.com/net/v1/domain/xfeat.net`.
  - `xfeat.ru`: registered 2026-11-18T09:10:52Z, paid until 2027-11-18, registrar REGRU-RU, state `REGISTERED, DELEGATED, VERIFIED`, registrant shown as private person; TCI whois `whois -h whois.tcinet.ru xfeat.ru`.
  - Both domains resolve through `ns1.reg.ru`/`ns2.reg.ru` to `95.163.244.138` and present a parking/registration host response.
  - **Owner confirmation (2026-12-27):** the project owner (`just-sultanov`) confirmed that both domains belong to them and are not attached to any service yet. Public RDAP/whois records corroborate registration date, expiry and registrar. A registrar receipt link is not published because the REG.RU account portal is login-only; the owner statement is the recorded confirmation.
- Public same-name conflicts (not a legal conclusion):
  - `https://github.com/pfnet-research/xfeat` — ML/computer-vision feature library; also `xfeat` package on PyPI by the same author/Preferred Networks (`https://pypi.org/pypi/xfeat/json`, HTTP 200).
  - `XFEAT X` USPTO record Serial No. 79214822 is recorded in `docs/reference/sources.md`; current register status/classes were not independently verified here.
  - GitHub name search shows multiple third-party ML/computer-vision projects using `xfeat`/`XFeat` names (`udaysankar01/xfeatSLAM`, `meyiao/xfeatc`, `DavideCatto/XFeat-ONNX`, and others).
  - crates.io search currently returns `xfeat` (ours) and `axfeat` (unrelated).
- Target jurisdictions and Nice classes for trademark search: **not specified in issue #1 or repository docs**; to be chosen together with a specialist search covering software and cloud-service classes before public launch (`XF-59`, `R7-BRAND-01`), per the owner decision of 2026-12-27 to defer the formal check for now.
- Receipt/link references: crates.io owners API above; RDAP/whois above; no domain registrar receipt or trademark search receipt is available yet. Do not commit payment data or secrets.
