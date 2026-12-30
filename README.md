# XFeat

XFeat is a platform for orchestrating AI development agents: multi-user task control, a distributed pool of isolated worker nodes, long-lived agent memory with provenance, and bitemporal run reproducibility based on immutable context manifests.

> **Status:** ready for implementation — Core v0.1; Block 0 launch gates passed (2026-12-28) and Block 1 starts with `XF-15`. Open items remain tracked in [the roadmap](docs/planning/roadmap.md).

## Prerequisites

- [mise](https://mise.jdx.dev/) — installs the pinned toolchains and linters from `mise.toml`.
- Git.
- Docker Engine or Docker Desktop with the Compose plugin — needed for the dev stack.
- Optional: [GitHub CLI](https://cli.github.com/) (`gh`) for the issue and pull request workflow.

CI uses standard GitHub-hosted runners (`ubuntu-latest`, `macos-latest`, `windows-latest`). Runner capabilities, the containerized integration test matrix and manual KVM prerequisites are described in [`deploy/ci/README.md`](deploy/ci/README.md) and [ADR-0021](docs/adr/0021-hosted-ci-runners-and-containerized-integration-tests.md).

## Local setup

```bash
mise trust          # once per checkout
mise run setup      # install pinned tools, git hooks and locked APM skills
mise run check      # validate config, Rust checks, linters and the dev Compose model
```

`mise run setup` installs the pinned tools, git hooks and locked APM skills explicitly. Implicit mise auto-install is disabled in `mise.toml` (`auto_install = false`), so `mise run check` and other validation tasks use the already-installed tool set without triggering downloads or builds. The pinned `sqlx-cli` is built with only the `postgres` and `rustls` features, so no `pkg-config` or OpenSSL development headers are required.

For the local dev stack use `mise run dev:up`, then `mise run dev:health` and `mise run dev:down`. All build, test and verification commands go through `mise run ...`; see [AGENTS.md](AGENTS.md) for repository conventions and the task workflow.

## Commands

Discover project tasks with `mise tasks --no-global`. Common tasks:

| Command                                                          | Purpose                                                            |
| ---------------------------------------------------------------- | ------------------------------------------------------------------ |
| `mise run setup`                                                 | Install pinned tools, git hooks and locked APM skills              |
| `mise run check`                                                 | Validate toolchain pin, Cargo workspace, Rust, fnox, Compose, lint |
| `mise run fmt`                                                   | Format Markdown, JSON, SQL, Rust and mise configuration            |
| `mise run rust:fmt` / `rust:clippy` / `rust:test` / `rust:build` | Individual Rust format, lint, test and build workflows             |
| `mise run rust:check`                                            | Rust formatting check, Clippy and library unit tests               |
| `mise run lint`                                                  | Run every lint, secret scan and APM audit                          |
| `mise run apm:install` / `apm:sync` / `apm:audit`                | Update the APM lockfile, materialize deployments, verify integrity |
| `mise run fnox:check` / `dev:config`                             | Validate fnox configuration and the dev Compose model              |
| `mise run dev:up` / `dev:health` / `dev:down`                    | Start, verify and stop the pinned dev stack                        |

Use `mise run <task>` instead of calling `cargo`, `rustc`, `fnox`, `apm`, `protoc`, `sqlx` or linters directly. For a one-off invocation of a pinned tool that has no task, run `mise exec -- <tool> ...`.

## Documentation

Start with the [documentation index](docs/README.md):

- [Architecture overview](docs/architecture/overview.md)
- [Glossary and naming rules](docs/glossary.md)
- [Architecture Decision Records](docs/adr/README.md)
- [Review contracts (revision 7)](docs/reference/review-r7.md)
- [Roadmap and gates](docs/planning/roadmap.md)

## CLI

The command-line interface is `xfeat` with the short alias `xf`.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
