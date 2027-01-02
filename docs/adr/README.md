# Architecture Decision Records

This directory records the architecture decisions of XFeat. Each decision is one numbered Markdown file, `NNNN-kebab-case-slug.md`, extracted from the technical specification (rev. 7, dated 2026-12-26).

## Process

- **Decisions are immutable.** Once an ADR is Accepted, its Context, Decision and Consequences are not rewritten to reflect later choices. Corrections of wording that do not change meaning are allowed; any change of decision requires a new ADR.
- **A new ADR supersedes an old one.** When a decision changes, write a new ADR with the next free number and set the old ADR's status to `Superseded by ADR-NNNN` (and the new one to `Accepted`, optionally noting `Supersedes ADR-NNNN`). Partially replaced decisions use `Amended by ADR-NNNN`.
- **Numbers are never reused.** Numbers are assigned sequentially (`0001`, `0002`, ...). Deleted, rejected or superseded numbers stay reserved.
- **Status values.** `Proposed`, `Accepted`, `Rejected`, `Superseded by ADR-NNNN`, `Amended by ADR-NNNN`, `Deprecated`.
- **Every ADR carries evidence.** Context states the forces and alternatives, the Decision states exactly what was chosen (preserving identifiers, names and numbers), Consequences state the trade-offs and follow-up obligations, and References cite the relevant specification sections and related ADRs.

## ADR template

```markdown
# ADR-NNNN: <English title>

- Status: Proposed | Accepted | Rejected | Superseded by ADR-NNNN | Amended by ADR-NNNN | Deprecated
- Date: YYYY-MM-DD
- Deciders: <who decided>

## Context

What problem or force requires a decision; alternatives considered and why they were not chosen.

## Decision

What was decided, stated precisely and completely.

## Consequences

What becomes easier or harder; risks, obligations and follow-up work.

## References

Specification sections, related ADRs.
```

## Index

| Number   | Title                                                                                                   | Status              | File                                                                                                                                   |
| -------- | ------------------------------------------------------------------------------------------------------- | ------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| ADR-0001 | XTDB and PostgreSQL as the two system-of-truth stores                                                   | Accepted            | [0001-xtdb-postgres-ssot.md](0001-xtdb-postgres-ssot.md)                                                                               |
| ADR-0002 | Two XTDB isolation modes per organization plus WORM audit                                               | Accepted            | [0002-xtdb-isolation-modes-and-worm-audit.md](0002-xtdb-isolation-modes-and-worm-audit.md)                                             |
| ADR-0003 | XTDB/PG ownership, strict fencing and `waiting_human` pause                                             | Accepted            | [0003-xtdb-pg-ownership-fencing-and-waiting-human.md](0003-xtdb-pg-ownership-fencing-and-waiting-human.md)                             |
| ADR-0004 | Versioned, partitioned memory search projection                                                         | Accepted            | [0004-versioned-partitioned-memory-search.md](0004-versioned-partitioned-memory-search.md)                                             |
| ADR-0005 | GPUI for Desktop and Web with isolation of the pre-1.0 API                                              | Accepted            | [0005-gpui-desktop-web-api-isolation.md](0005-gpui-desktop-web-api-isolation.md)                                                       |
| ADR-0006 | Terminal emulation on `libghostty-vt 1.0`                                                               | Accepted            | [0006-terminal-libghostty-vt.md](0006-terminal-libghostty-vt.md)                                                                       |
| ADR-0007 | PII data map, external Erasure Ledger, S3 crypto-shredding and GDPR `ERASE`                             | Accepted            | [0007-pii-data-map-erasure-ledger-and-crypto-shredding.md](0007-pii-data-map-erasure-ledger-and-crypto-shredding.md)                   |
| ADR-0008 | SeaweedFS 4.x as object storage                                                                         | Accepted            | [0008-seaweedfs-object-storage.md](0008-seaweedfs-object-storage.md)                                                                   |
| ADR-0009 | Two-tier sandbox isolation, `required_isolation_tier` and node attestation                              | Accepted            | [0009-two-tier-sandbox-isolation-and-node-attestation.md](0009-two-tier-sandbox-isolation-and-node-attestation.md)                     |
| ADR-0010 | Third-party agents and subscriptions                                                                    | Accepted            | [0010-external-agents-and-subscriptions.md](0010-external-agents-and-subscriptions.md)                                                 |
| ADR-0011 | Safe A2UI on top of GPUI                                                                                | Accepted            | [0011-safe-a2ui-over-gpui.md](0011-safe-a2ui-over-gpui.md)                                                                             |
| ADR-0012 | Secretless-First, host-side microVM topology and signing-only SSH                                       | Accepted            | [0012-secretless-first-host-side-proxies-and-ssh-signing.md](0012-secretless-first-host-side-proxies-and-ssh-signing.md)               |
| ADR-0013 | Single three-tier architecture, thin clients, one `xfeat-worker` process per server, no built-in Mode C | Accepted            | [0013-three-tier-architecture-thin-clients-single-server-worker.md](0013-three-tier-architecture-thin-clients-single-server-worker.md) |
| ADR-0014 | Multi-repository workspace, CoW materialization, JIT via MCP and `ChangeSet`                            | Accepted            | [0014-multi-repository-workspace-cow-jit-mcp-and-changeset.md](0014-multi-repository-workspace-cow-jit-mcp-and-changeset.md)           |
| ADR-0015 | Team-owned agent profiles, optional team hierarchy, `skill_bundles` and `delegation_policy`             | Accepted            | [0015-team-owned-agent-profiles-and-team-hierarchy.md](0015-team-owned-agent-profiles-and-team-hierarchy.md)                           |
| ADR-0016 | Unified DevEx through `mise`, `fnox` and `mise tasks`                                                   | Accepted            | [0016-unified-devex-mise-fnox.md](0016-unified-devex-mise-fnox.md)                                                                     |
| ADR-0017 | Uniform style of full names without abbreviations                                                       | Amended by ADR-0020 | [0017-full-names-without-abbreviations.md](0017-full-names-without-abbreviations.md)                                                   |
| ADR-0018 | macOS microVM runtime for `xfeat-worker` — `libkrun` via `krunkit`                                      | Accepted            | [0018-macos-microvm-runtime-libkrun-krunkit.md](0018-macos-microvm-runtime-libkrun-krunkit.md)                                         |
| ADR-0019 | Cryptographic primitives and post-quantum migration path                                                | Accepted            | [0019-cryptographic-primitives-and-post-quantum-migration.md](0019-cryptographic-primitives-and-post-quantum-migration.md)             |
| ADR-0020 | Token-based naming lint via typos                                                                       | Accepted            | [0020-token-based-naming-lint-via-typos.md](0020-token-based-naming-lint-via-typos.md)                                                 |
| ADR-0021 | Hosted CI runners and containerized integration tests                                                   | Amended by ADR-0022 | [0021-hosted-ci-runners-and-containerized-integration-tests.md](0021-hosted-ci-runners-and-containerized-integration-tests.md)         |
| ADR-0022 | Three-layer test architecture                                                                           | Accepted            | [0022-three-layer-test-architecture.md](0022-three-layer-test-architecture.md)                                                         |
| ADR-0023 | Trusted Git signing policy, identity and reference contracts                                            | Accepted            | [0023-trusted-git-signing-policy-and-reference-contracts.md](0023-trusted-git-signing-policy-and-reference-contracts.md)               |
| ADR-0024 | SSH bot key lifecycle, host-side credential delivery and HSM boundary                                   | Accepted            | [0024-ssh-bot-key-lifecycle-and-host-side-credentials.md](0024-ssh-bot-key-lifecycle-and-host-side-credentials.md)                     |
| ADR-0025 | Host Git gateway transport, pack limits, destination policy and materialization                         | Accepted            | [0025-git-gateway-transport-pack-limits-and-materialization.md](0025-git-gateway-transport-pack-limits-and-materialization.md)         |
| ADR-0026 | Git gateway and SSH signing audit contract                                                              | Accepted            | [0026-git-gateway-and-ssh-signing-audit-contract.md](0026-git-gateway-and-ssh-signing-audit-contract.md)                               |
