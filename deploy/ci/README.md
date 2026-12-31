# CI runners

`.github/workflows/ci.yml` runs on standard GitHub-hosted runners for the public `just-sultanov/xfeat` repository (personal GitHub Free account). Standard runners are free of minute charges for public repositories. GitHub limits the account to 20 concurrent jobs and 6 hours per job, and larger hosted runners are not available on the Free plan.

All build, test and verification commands go through `mise run ...`; workflows only check out the repository, install the pinned mise version (`2026.12.19` via `jdx/mise-action`) and invoke tasks from `mise-tasks/` (ADR-0016, ADR-0021).

## Workflow jobs

| Job                | Runner (`runs-on`)     | Purpose                                                                                                                                                                                                                                                                                 |
| ------------------ | ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `changes`          | `ubuntu-latest`        | Detect whether dev-stack paths changed.                                                                                                                                                                                                                                                 |
| `checks`           | `ubuntu-latest`        | Run `mise run check`: toolchain, Cargo workspace, Rust checks, `fnox`, Compose model and linters.                                                                                                                                                                                       |
| `compose`          | `ubuntu-latest`        | When the dev-stack definition changed (or on `workflow_dispatch`), run `mise run dev:up` and `mise run dev:down`.                                                                                                                                                                       |
| `macos-platform`   | `macos-latest`         | Verify the pinned mise toolchain on hosted macOS arm64 via `mise run ci:platform-check`.                                                                                                                                                                                                |
| `windows-platform` | `windows-latest`       | Verify the pinned mise toolchain on hosted Windows x64 via `mise run ci:platform-check` (Git Bash, `shell: bash`).                                                                                                                                                                      |
| `integration`      | `ubuntu-latest` matrix | Run verified integration suites, one separate ephemeral job per matrix entry (`timeout-minutes: 60`, `fail-fast: false`, `fetch-depth: 0`); container-backed entries use the preinstalled Docker Engine and Compose, while `xfeat-secrets` and `xfeat-git` are Docker-free host suites. |

The `integration` matrix contains:

- `test:integration -- -p xfeat-pg`
- `test:integration -- -p xfeat-xtdb`
- `test:integration -- -p xfeat-store`
- `test:integration -- -p xfeat-secrets`
- `test:integration -- -p xfeat-git`
- `test:integration -- -p xfeat-server`

Each matrix entry gets its own ephemeral `ubuntu-latest` runner, so PostgreSQL/XTDB containers and host ports do not conflict across tasks, and one failing suite does not cancel the others.

These suites are not in the hosted integration matrix yet:

- `test:system:sandbox-linux`, `test:system:git-sandbox`, `test:system:pause-resume`, `test:system:backup-restore`, `test:system:web` and `test:system:macos-microvm` need KVM/gVisor, a macOS microVM (`libkrun`/`krunkit`) or heavy resources, or have not been verified on hosted runners.

## Hosted runner capabilities and limits

| Runner           | Architecture and resources                   | Docker and services                                                                        | Virtualization limits                                                                                                                                                                                                                                                                          |
| ---------------- | -------------------------------------------- | ------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ubuntu-latest`  | x64, 4 CPU, 16 GB RAM, 14 GB SSD             | Docker Engine and Compose are preinstalled; Linux containers and `services:` are supported | No officially supported nested virtualization (experimental); `/dev/kvm` may be present experimentally, but privileged devices, `/dev/vhost-vsock`, `/dev/fuse`, host `containerd`/`ctr`, `--shm-size=4g` and stable KVM are not guaranteed, so Kata/gVisor/KVM harnesses are not in hosted CI |
| `macos-latest`   | arm64 (Apple M1), 3 CPU, 7 GB RAM, 14 GB SSD | No Docker daemon                                                                           | Nested virtualization, `Hypervisor.framework` and `krunkit` are not officially supported; macOS microVM evidence remains `[REQUIRES VERIFICATION]`                                                                                                                                             |
| `windows-latest` | x64, Git Bash available                      | Docker targets Windows containers; Linux-service tests run only on `ubuntu-latest`         | Hyper-V and WSL2 are present, but nested virtualization is not officially supported and WSL2 hangs in about 1-2% of jobs; Windows nested virtualization evidence remains `[REQUIRES VERIFICATION]`                                                                                             |

GitHub-hosted runners also enforce the 6-hour job limit and a 14 GB SSD on each standard runner; the `integration` matrix uses 60-minute timeouts to catch hangs early.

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
