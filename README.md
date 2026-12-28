# XFeat

XFeat is a platform for orchestrating AI development agents: multi-user task control, a distributed pool of isolated worker nodes, long-lived agent memory with provenance, and bitemporal run reproducibility based on immutable context manifests.

> **Status:** ready for implementation — Core v0.1 (technical specification v1, revision 7, 2026-12-26; Block 0 core launch gates passed at `XF-14` on 2026-12-28, see the [gate report](docs/spikes/XF-14.md)). Block 1 starts with `XF-15`; non-blocking spikes `XF-11`/`XF-12` and `[REQUIRES VERIFICATION]` items remain tracked.

## Prerequisites

- [mise](https://mise.jdx.dev/) — installs the pinned toolchain from `mise.toml` (Rust 1.100.1 + nightly for WASM, Zig, `protoc`, `sqlx-cli`, `cargo-deny`, APM, `fnox`, `hk` and linters).
- Git.
- Docker Engine or Docker Desktop with the Compose plugin — needed for the dev stack and `mise run check`.
- Linux only: `/dev/kvm` with Kata Containers and gVisor for sandbox checks (`mise run ci:kvm-check`); not needed for docs-only work.
- Linux x86_64 only: Docker, host `containerd`/`ctr`, `zig`, `/dev/kvm`, `/dev/vhost-vsock` and `/dev/fuse` for the `XF-5` Kata + gVisor spike (`mise run sandbox:linux-spike`); `git` and `ssh-keygen` are also needed for the `XF-7` safe Git, Git gateway and SSH signing proxy spike (`mise run git:spike`), which installs the `x86_64-unknown-linux-musl` Rust target if missing; Docker and `zig` are needed for the `XF-8` pause/resume spike (`mise run runtime:spike`), which uses rootless gVisor and already builds the static guest helper.
- macOS arm64 only: `krunkit` (`brew install krunkit`) for the `XF-13` microVM spike (`mise run sandbox:spike`).
- Optional: GitHub CLI (`gh`) for the issue and pull request workflow.

## Local setup

```bash
mise trust          # once per checkout
mise run setup      # install pinned tools, git hooks and locked APM skills
mise run check      # validate toolchain, config, dev Compose model, Rust checks and linters
```

`mise run setup` runs `mise install`, installs the hooks with `hk install --mise`, and materializes the APM skills with `apm install --frozen`. For the local dev stack use `mise run dev:up`, then `mise run dev:health` / `mise run dev:down`.

## Documentation

All project documentation lives in [`docs/`](docs/README.md):

- [Documentation index](docs/README.md)
- [Glossary and naming rules](docs/glossary.md)
- [Architecture overview](docs/architecture/overview.md)
- [Architecture Decision Records](docs/adr/README.md)
- [Review contracts (revision 7)](docs/reference/review-r7.md)

## CLI

The command-line interface is `xfeat` with the short alias `xf`.

## Repository status

The toolchain, dev stack, linting and CI are bootstrapped. The Cargo workspace currently contains the `crates/xfeat-xtdb` prototype from the `XF-2` XTDB spike, the `crates/xfeat-store` prototype from the `XF-9` backup/restore, Erasure Ledger and WORM Object Lock spike, the `crates/xfeat-sandbox` prototypes from the `XF-5` Linux Kata/gVisor spike and the `XF-13` macOS microVM spike, the `crates/xfeat-secrets` prototypes from the `XF-6` Secretless Egress Proxy and SSRF/DNS-pinning spike (`mise run secrets:spike`) and the `XF-7` signing-only SSH Proxy, the `crates/xfeat-git` prototype from the `XF-7` safe materialization and host-side Git gateway spike (`mise run git:spike`), the `crates/xfeat-runtime` and `crates/xfeat-worker` prototypes from the `XF-8` agent session pause/resume on another node spike (`mise run runtime:spike`), and the `crates/xfeat-ui`, `crates/xfeat-desktop` and `crates/xfeat-web` prototypes from the `XF-10` GPUI Desktop/Web spike (`mise run ui:spike`); implementation crates are added by the tasks tracked in GitHub Issues.

## Agent skills

Agent skills and packages are managed with [APM](https://microsoft.github.io/apm/) via `apm.yml` and `apm.lock.yaml`. Project-local skills live in `ai/xfeat-skills/`. Deployed `.agents/skills/` and `.opencode/agents/` are generated and gitignored; `mise run setup` materializes them after cloning.

```bash
mise run apm:sync    # materialize the locked skills into .agents/skills/ and .opencode/agents/
mise run apm:audit   # verify lockfile, drift and content integrity
```

See [AGENTS.md](AGENTS.md) for the APM workflow and repository conventions.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
