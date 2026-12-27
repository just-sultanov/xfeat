# ADR-0009: Two-tier sandbox isolation, `required_isolation_tier` and node attestation

- Status: Accepted
- Date: 2026-12-26
- Deciders: XFeat architecture (initial baseline)

## Context

Security-First requires that any agent execution on operator nodes (`shared_organization`, `project_dedicated`) runs exclusively inside an isolated sandbox with a declarative `SandboxPolicy`; on user nodes (`personal_local`) the sandbox is mandatory in `xfeat-worker` code but, without hardware attestation, the node is lower-trust and marked `unattested`. Hosts may differ in available kernel isolation: Linux with KVM can run Kata Containers microVMs, Linux without KVM falls back to gVisor's user-space kernel, and macOS/Windows need microVM drivers. Alternatives considered: direct Firecracker VMM (requires its own orchestrator; reserved for > 100 sandboxes per node with memory snapshots) and `runc` (violates Security-First and is excluded). Plan B5 allows an alternative Windows/macOS microVM driver behind the `SandboxDriver` trait without blocking Linux nodes.

## Decision

Linux KVM — Kata (`microvm`); Linux without KVM — gVisor (`userspace_kernel`); macOS — `libkrun`/`sbx`/Podman (`microvm`); Windows — a microVM on top of WHP (fixed in spike `XF-12`, does not block Block 1). The server computes `supported_isolation_tiers` from `sandbox_runtimes` using a hard matrix and matches `ClaimRun` by rank `>=`. Operator nodes have `attestation_status = 'operator_managed'`/`'attested'`; user `personal_local` nodes without hardware attestation are marked `unattested` and do not receive tasks with `require_attested_sandbox = true`.

## Consequences

- `SandboxPolicy` merges strictly as a strengthening floor across `parent_organization → organization → project → agent`; `require_attested_sandbox = true` cannot be turned off by a child entity.
- `personal_local` nodes are lower-trust: they receive no corporate secrets (including JIT by default) and no tasks requiring an attested sandbox. A `single-node` owner may set `require_attested_sandbox = false` for their own projects while keeping the mandatory sandbox.
- gVisor incurs syscall overhead (for example slower `cargo build`); `userspace_kernel` nodes never accept tasks with `required_isolation_tier = microvm`.
- Unknown runtime or tier values must raise an explicit error in `runtime_isolation_tier()` and `isolation_tier_rank()` rather than returning `NULL`.
- Windows WHP and macOS microVM drivers are selected in early independent Block 0 spikes (`XF-12`, `XF-13`) behind `SandboxDriver`.

## References

- Spec §0 "Key architectural decisions" summary table (Nodes and sandboxes (Security-First))
- Spec §6.2 (enrollment and compatibility matrix), §6.4 (declarative `SandboxPolicy` and mandatory isolation), §8.2 (organization isolation matrix: Worker Nodes & Sandbox)
- Spec §11.2 (Plan B5), §12 (risks: cross-platform microVM drivers, gVisor overhead and `personal_local` trust), §13 (alternatives: Firecracker, `runc`), §15.2 item 2
- Related ADRs: ADR-0012
