# ADR-0013: Single three-tier architecture, thin clients, one `xfeat-worker` process per server, no built-in Mode C

- Status: Accepted
- Date: 2026-12-26
- Deciders: XFeat architecture (initial baseline)

## Context

Earlier revisions assumed a built-in local Control Plane (`xfeat-local`) for local use. Supporting a separate embedded mode would duplicate behavior and protocol between a team cluster, a personal VPS and a developer machine. One protocol, one codebase and zero duplication are preferred, while a lightweight `single-node` profile should still run on a personal VPS or local machine. Closing the Desktop window must not terminate running sandboxes, so the worker must not be embedded in the GUI. Multiple servers (personal VPS, localhost, different companies) must be reachable from one desktop client without mixing their data, and a worker must serve exactly one server. Running a single-node server on a local machine requires Docker/Podman, which is acceptable for developers.

## Decision

Instead of the built-in `xfeat-local`, a single `xfeat-server` is used in two deployment profiles (`team` with Kafka + OIDC and lightweight `single-node` for VPS/local machine with XTDB `!Local` without Kafka and built-in `local` login). `xfeat-worker` runs as a separate cross-platform daemon (Linux/macOS/Windows) following the rule 1 process = 1 server without embedding into the GUI. `xfeat-desktop`, `xfeat-web` and CLI `xfeat` are pure thin clients with `ConnectionProfile`, sharing tokens and UI stores without merging data from different servers.

## Consequences

- Both profiles use the same stack (Rust Control Plane, XTDB 2.2.1, PostgreSQL 19 + `pgvector` 1.0, SeaweedFS 4.x); `team` uses Active-Standby `xfeat-server` with Kafka and OIDC, `single-node` uses XTDB `!Local` and built-in `local` authentication.
- `xfeat-worker` is installed as a host-native process (system-level service for operator nodes, user-level daemon for `personal_local`) and requires Docker/Podman for the `single-node` stack on a local machine.
- `ConnectionProfile` isolates per-server namespaces in OS Keychain, `xfeat-ui-state` stores and a visible active-profile badge; data, tasks and memory of different servers are never merged.
- A laptop serving multiple servers runs one `xfeat-worker` instance per server with separate configs, mTLS certificates and data directories; no multiplexing in one process.

## References

- Spec §0 "Key architectural decisions" summary table (Topology and deployment)
- Spec §1.2 (unified architecture and deployment profiles), §3.1 (components), §4.1 (`single-node` profile), §10.1 (Cargo workspace)
- Related ADRs: ADR-0005, ADR-0008
