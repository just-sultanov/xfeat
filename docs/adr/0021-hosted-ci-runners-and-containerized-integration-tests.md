# ADR-0021: Hosted CI runners and containerized integration tests

- Status: Amended by ADR-0022
- Date: 2026-12-29
- Deciders: XFeat architecture (CI migration)

## Context

`just-sultanov/xfeat` is a public repository owned by a personal GitHub Free account. Standard GitHub-hosted runners (`ubuntu-latest`, `macos-latest`, `windows-latest`) are free of minute charges for public repositories, subject to 20 concurrent jobs and 6 hours per job; larger hosted runners are not available on the Free plan.

The previous `.github/workflows/ci.yml` ran base checks and the dev Compose smoke test on hosted `ubuntu-latest`, while three platform jobs (`kvm-sandbox`, `macos-runner`, `windows-runner`) were gated by the `XFEAT_SELF_HOSTED_RUNNERS` repository variable. No self-hosted runners were registered, the variable was unset, and those jobs were always skipped. Requiring self-hosted pools left macOS, Windows and container-backed integration tests without regular CI coverage.

Hosted runner capabilities and limits differ sharply:

- `ubuntu-latest` is x64 with Docker Engine and Compose preinstalled, 4 CPU, 16 GB RAM and 14 GB SSD; Linux containers and GitHub Actions `services:` are supported only on Ubuntu hosted runners. Nested virtualization is not officially supported on standard x64 `ubuntu-latest` (it is experimental); `/dev/kvm` may appear experimentally, but Kata/gVisor also require privileged device access, `/dev/vhost-vsock`, `/dev/fuse`, host `containerd`/`ctr`, `--shm-size=4g` and stable KVM, none of which are guaranteed on hosted runners.
- `macos-latest` is arm64 (Apple M1) with 3 CPU, 7 GB RAM and 14 GB SSD, has no Docker daemon, and does not officially support nested virtualization, `Hypervisor.framework` or `krunkit`.
- `windows-latest` is x64 with Git Bash; Hyper-V and WSL2 are present, but nested virtualization is not officially supported and WSL2 hangs in roughly 1-2% of jobs. Windows runners support Windows containers only, so Linux-service tests must stay on Ubuntu.

The repository already has Docker-backed spike harnesses under `mise run spike:xfNN:test`; `mise run rust:test` runs only `--lib` unit tests. Several containerized harnesses were verified locally on Ubuntu with Docker (`spike:xf6:test`, `spike:xf16:test`, `spike:xf19:test`, `spike:xf21:test`) and are suitable for a hosted Ubuntu matrix. ADR-0016 requires `mise`/`fnox` as the single developer and CI command surface: workflows only check out the repository, install the pinned mise version with `jdx/mise-action` and invoke `mise run ...`.

## Decision

Use standard GitHub-hosted runners as the only CI runner pool:

- `changes`, `checks`, `compose` and the integration matrix run on `ubuntu-latest`;
- `macos-platform` runs `mise run ci:platform-check` on `macos-latest`;
- `windows-platform` runs `mise run ci:platform-check` on `windows-latest` with `shell: bash`;
- the gated self-hosted jobs and the `XFEAT_SELF_HOSTED_RUNNERS` dependency are removed; no self-hosted runner pool or gate variable is configured.

Run the verified container-backed integration suite as a `ubuntu-latest` matrix with `fail-fast: false`, `timeout-minutes: 60`, `fetch-depth: 0`, one separate ephemeral job per task:

- `spike:xf6:test`
- `spike:xf16:test`
- `spike:xf17:test`
- `spike:xf19:test`
- `spike:xf20:test`
- `spike:xf21:test`
- `spike:xf22:test`
- `spike:xf23:test`

Each matrix entry runs in its own job so PostgreSQL/XTDB containers, host ports, memory and 14 GB of disk do not conflict across tasks. `spike:xf17:test` is in the hosted matrix after the BlobStore regression fix (PUT status check plus a failed-upload test). The following harnesses remain outside the hosted matrix: `spike:xf2:test`, `spike:xf5:test`, `spike:xf7:test`, `spike:xf8:test`, `spike:xf9:test`, `spike:xf10:test` and `spike:xf13:test` (KVM/gVisor, macOS microVM, heavy resources or not yet verified on hosted runners), and `spike:xf18:test` until it is verified on a hosted runner.

KVM/Kata, gVisor, macOS microVM (`libkrun`/`krunkit`) and Windows nested virtualization are not part of hosted CI: standard hosted runners do not officially support nested virtualization and do not guarantee the privileged/device, `containerd`/`ctr`, shared-memory and stable-KVM prerequisites for Kata/gVisor. `mise run ci:kvm-check` remains a manual prerequisite check for a future KVM-capable runner (dedicated or bare-metal), and the `XF-30` gate ("3 consecutive runs in CI with a KVM runner") remains open; hosted CI does not satisfy it. `mise`/`fnox` remain the single command surface, and workflows add no actions beyond pinned `actions/checkout` and `jdx/mise-action`.

## Consequences

- Public-repository CI minutes are free on standard hosted runners; the account remains bounded by 20 concurrent jobs, 6 hours per job and standard runner resources (14 GB SSD), so matrix entries are isolated per job and use a 60-minute timeout.
- Container-backed integration coverage runs on real Docker Engine/Compose for every push and pull request without maintaining a self-hosted pool; failures in one harness do not cancel the others.
- Hosted macOS and Windows jobs verify the pinned toolchain on real arm64 macOS and x64 Windows runners, but standard hosted runners do not officially support nested virtualization or guarantee KVM/Kata/gVisor prerequisites (privileged devices, `/dev/vhost-vsock`, `/dev/fuse`, host `containerd`/`ctr`, `--shm-size=4g` and stable KVM). KVM/Kata evidence and the `XF-30` gate remain `[REQUIRES VERIFICATION]` until a KVM-capable runner (dedicated or bare-metal) is available.
- Linux-service tests and Compose-based tests stay on Ubuntu; macOS and Windows jobs cannot run Linux containers.
- Future containerized tests may use the existing Docker harness pattern, testcontainers-rs or Actions `services:` on `ubuntu-latest`, but each addition must fit the 14 GB disk and be verified on a hosted runner before joining the matrix.
- The CI runner documentation (`deploy/ci/README.md`) and affected spike reports describe the hosted topology and keep the manual KVM prerequisites visible.

## References

- ADR-0016 (Unified DevEx through `mise`, `fnox` and `mise tasks`), ADR-0009 (two-tier sandbox isolation), ADR-0012 (Secretless-First host-side topology), ADR-0018 (macOS microVM runtime)
- [deploy/ci/README.md](../../deploy/ci/README.md)
- [.github/workflows/ci.yml](../../.github/workflows/ci.yml)
- [XF-1 spike report](../spikes/XF-1.md), [XF-5 spike report](../spikes/XF-5.md), [XF-14 gate report](../spikes/XF-14.md), [XF-23 spike report](../spikes/XF-23.md)
- GitHub Docs: [About GitHub-hosted runners](https://docs.github.com/en/actions/using-github-hosted-runners/about-github-hosted-runners), [`actions/runner-images`](https://github.com/actions/runner-images)
