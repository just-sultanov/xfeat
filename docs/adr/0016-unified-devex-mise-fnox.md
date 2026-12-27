# ADR-0016: Unified DevEx through `mise`, `fnox` and `mise tasks`

- Status: Accepted
- Date: 2026-12-26
- Deciders: XFeat architecture (initial baseline)

## Context

Toolchains (Rust, Zig, `wasm-opt`, `protoc`, `sqlx-cli`, `cargo-deny`), dev/CI secrets and build/test commands must be reproducible locally and in CI, with unified names across all layers and no manual mappings or separate task runners. `mise` (`mise.toml`, `mise-tasks/`) manages toolchains and tasks, and `fnox` (`fnox.toml`) manages dev secrets and variables. The team must install `mise` locally and in the CI runner.

## Decision

Centralization of toolchains, dev secrets and tasks in `mise.toml`, `fnox.toml`, `mise-tasks/` without `Makefile` and `justfile`.

## Consequences

- All toolchains, environment variables, dev secrets and build/test/CI commands are managed exclusively through `mise` and `fnox`; `Makefile`, `justfile` and third-party task runners are forbidden.
- Dev/CI secrets live in `fnox.toml` integration with `mise` and are not committed to git; toolchains are pinned (`rust-toolchain.toml` with Rust `1.100.1` stable and `nightly-2026-12-20` for `xfeat-web` WASM).
- `mise-tasks/` contains file-based tasks for FFI/WASM builds, test stands, migrations, `lint:naming` and CI.
- Every developer and CI runner must have `mise` installed.

## References

- Spec §0 "Key architectural decisions" summary table (Repository management (DevEx) and naming)
- Spec §10.1 (repository structure: `mise.toml`, `fnox.toml`, `mise-tasks/`, DevEx management)
- Related ADRs: ADR-0017
