# CI runners

`.github/workflows/ci.yml` runs on standard GitHub-hosted runners for the public `just-sultanov/xfeat` repository (personal GitHub Free account). Standard runners are free of minute charges for public repositories. GitHub limits the account to 20 concurrent jobs and 6 hours per job, and larger hosted runners are not available on the Free plan.

All build, test and verification commands go through `mise run ...`; workflows only check out the repository, install the pinned mise version (`2026.12.19` via `jdx/mise-action`) and invoke tasks from `mise-tasks/` (ADR-0016, ADR-0021, ADR-0022).

## Workflow jobs

| Job                | Runner (`runs-on`)     | Purpose                                                                                                                                                                                                                                                                                                                                                                                                |
| ------------------ | ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `changes`          | `ubuntu-latest`        | Detect whether dev-stack paths changed (`deploy`, `mise-tasks/dev`, `mise.toml`, `fnox.toml` and `.github/workflows/ci.yml`).                                                                                                                                                                                                                                                                          |
| `checks`           | `ubuntu-latest`        | Run `mise run check`: toolchain pin, Cargo workspace, Rust checks, `fnox`, Compose model and linters; Docker-free, unit layer only.                                                                                                                                                                                                                                                                    |
| `compose`          | `ubuntu-latest`        | When the dev-stack definition changed (dev-stack paths or `.github/workflows/ci.yml`, or on `workflow_dispatch`), run `mise run dev:up` and `mise run dev:down` (`timeout-minutes: 45`). Kept to verify the six-service dev-stack health independent of the self-contained test fixtures (`needs: changes`, `if: needs.changes.outputs.dev_stack == 'true'`).                                          |
| `macos-platform`   | `macos-latest`         | Verify the pinned mise toolchain on hosted macOS arm64 via `mise run ci:platform-check`.                                                                                                                                                                                                                                                                                                               |
| `windows-platform` | `windows-latest`       | Verify the pinned mise toolchain on hosted Windows x64 via `mise run ci:platform-check` (Git Bash, `shell: bash`).                                                                                                                                                                                                                                                                                     |
| `integration`      | `ubuntu-latest` matrix | Run verified integration suites, one separate ephemeral job per crate (`timeout-minutes: 60`, `fail-fast: false`, `fetch-depth: 0`, pinned `actions/checkout` and `jdx/mise-action` with mise `2026.12.19`, `cache: true`, `mise run ${{ matrix.task }}`); container-backed entries use the preinstalled Docker Engine and Compose, while `xfeat-secrets` and `xfeat-git` are Docker-free host suites. |
| `system`           | `ubuntu-latest` matrix | Run hosted-verifiable system suites, one separate ephemeral job per matrix entry (`timeout-minutes: 60`, `fail-fast: false`, `fetch-depth: 0`, same pinned actions and mise invocation); the matrix contains only `test:system:smoke`, registered in `hosted_suites=(smoke)`.                                                                                                                          |

The `integration` matrix contains:

- `test:integration -- -p xfeat-test-support`
- `test:integration -- -p xfeat-pg`
- `test:integration -- -p xfeat-xtdb`
- `test:integration -- -p xfeat-store`
- `test:integration -- -p xfeat-secrets`
- `test:integration -- -p xfeat-git`
- `test:integration -- -p xfeat-server`

Each matrix entry gets its own ephemeral `ubuntu-latest` runner, so PostgreSQL/XTDB containers and host ports do not conflict across tasks, and one failing suite does not cancel the others. `xfeat-test-support` covers the shared fixture integration targets (`kafka`, `postgres`, `seaweedfs`, `stacks`, `xtdb`); `xfeat-server` includes the XF-18 projector coverage.

The `system` matrix contains:

- `test:system:smoke`

`test:system:smoke` is Docker-free and verifies task discovery and the `_lib.sh` prerequisite helpers. The aggregate `mise run test:system` task runs only suites registered in `hosted_suites` in `mise-tasks/test/system/_default` (currently `smoke`) and prints an explicit-only notice with `mise run test:system:<suite>` for every other suite; the aggregate task is not a CI matrix entry.

These suites are not in hosted CI:

- `test:system:sandbox-linux` — needs `/dev/kvm` and Kata/gVisor devices (`/dev/vhost-vsock`, `/dev/fuse`) plus privileged host `containerd`/`ctr`, which standard hosted `ubuntu-latest` does not guarantee.
- `test:system:git-sandbox` — depends on the Linux sandbox KVM/gVisor/Kata devices and host-side sandbox tooling; same hosted limit as `sandbox-linux`.
- `test:system:pause-resume` — requires Linux x86_64, Docker and rootless user namespaces for gVisor `runsc` (no privileged devices or `/dev/shm` requirement); not verified on hosted `ubuntu-latest`.
- `test:system:backup-restore` — uses direct `docker run` rather than Compose for five containers and seven named volumes to exercise the WORM restore path, and requires at least 5 GiB free disk; not verified on hosted `ubuntu-latest` within the 14 GB disk and 60-minute job limits.
- `test:system:web` — Docker-free; requires macOS (`Darwin`), Playwright Chromium/Firefox browsers, Caddy, `brotli`, the nightly Rust toolchain with `rust-src` and `wasm32-unknown-unknown`, `wasm-bindgen`/`wasm-opt`, and a GUI/GPU session for the desktop visual and benchmark checks; not verified on hosted macOS runners.
- `test:system:macos-microvm` — needs macOS arm64 with `libkrun`/`krunkit` and nested virtualization, which hosted `macos-latest` does not officially support.

No KVM, gVisor or macOS microVM suite is in hosted CI; all six explicit suites remain manual under `mise run test:system:<suite>`. The aggregate `mise run test:system` covers only hosted-verifiable suites and never runs these explicit-only suites.

## Hosted runner capabilities and limits

| Runner           | Architecture and resources                   | Docker and services                                                                        | Virtualization limits                                                                                                                                                                                                                                                                          |
| ---------------- | -------------------------------------------- | ------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ubuntu-latest`  | x64, 4 CPU, 16 GB RAM, 14 GB SSD             | Docker Engine and Compose are preinstalled; Linux containers and `services:` are supported | No officially supported nested virtualization (experimental); `/dev/kvm` may be present experimentally, but privileged devices, `/dev/vhost-vsock`, `/dev/fuse`, host `containerd`/`ctr`, `--shm-size=4g` and stable KVM are not guaranteed, so Kata/gVisor/KVM harnesses are not in hosted CI |
| `macos-latest`   | arm64 (Apple M1), 3 CPU, 7 GB RAM, 14 GB SSD | No Docker daemon                                                                           | Nested virtualization, `Hypervisor.framework` and `krunkit` are not officially supported; macOS microVM evidence remains `[REQUIRES VERIFICATION]`                                                                                                                                             |
| `windows-latest` | x64, Git Bash available                      | Docker targets Windows containers; Linux-service tests run only on `ubuntu-latest`         | Hyper-V and WSL2 are present, but nested virtualization is not officially supported and WSL2 hangs in about 1-2% of jobs; Windows nested virtualization evidence remains `[REQUIRES VERIFICATION]`                                                                                             |

GitHub-hosted runners also enforce the 6-hour job limit and a 14 GB SSD on each standard runner; the `integration` and `system` matrix jobs use 60-minute timeouts to catch hangs early.

## KVM and Kata prerequisites (manual verification)

KVM/Kata/gVisor prerequisites are not part of hosted CI. On a future KVM-capable runner (for example a dedicated or bare-metal Linux host), verify them manually with `mise run ci:kvm-check`:

```sh
# On the Linux runner host, as root:
ls -l /dev/kvm
usermod -aG kvm <runner-user>
# Install Kata Containers (kata-runtime) and gVisor (runsc) from their official packages.
kata-runtime --version
runsc --version
```

`mise run ci:kvm-check` fails unless `/dev/kvm` is a character device readable and writable by the runner user and both `kata-runtime` and `runsc` are on `PATH`. No self-hosted runner pool or `XFEAT_SELF_HOSTED_RUNNERS` variable is configured.

The `XF-30` gate ("3 consecutive runs in CI with a KVM runner") remains open; hosted CI does not close it. Standard GitHub-hosted Ubuntu runners do not officially support nested virtualization (experimental): `/dev/kvm` may be present experimentally, but Kata/gVisor also require privileged access, `/dev/vhost-vsock`, `/dev/fuse`, host `containerd`/`ctr`, `--shm-size=4g` and stable KVM, which hosted runners do not guarantee. KVM/Kata verification stays `[REQUIRES VERIFICATION]` until a KVM-capable runner (dedicated or bare-metal) exists.
