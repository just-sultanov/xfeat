# XFeat Documentation

Index of the English project documentation (technical specification v1, revision 7, 2026-12-26).

## Getting started

- [Glossary and naming rules](glossary.md) — canonical full identifiers, `UserId` vs `OrganizationMemberId`, forbidden abbreviations
- [Architecture overview](architecture/overview.md) — product scope, deployment profiles, components, protocols, NFRs
- [Issue workflow](process/issue-workflow.md) — `XF-<N>` identifiers, milestones, labels, docs/issue synchronization
- [Testing](process/testing.md) — three-layer test architecture (unit, integration, system), layer commands, container isolation and CI matrix (ADR-0022)
- [Disaster Recovery Runbook](process/dr-runbook.md) — coordinated backup/restore, external Erasure Ledger replay, WORM perimeter and organization purge teardown

## Architecture

- [Overview](architecture/overview.md)
- [Data and storage](architecture/data-and-storage.md) — SSoT ownership, XTDB → PostgreSQL projector, backup/DR, leader leases
- [Domain model and lifecycle](domain-model.md) — tasks, DAG, runs, attempt semantics
- [Orchestration](architecture/orchestration.md) — worker registry, claim/fencing, sandboxing, runtime adapters, multi-repository workspace, teams, budgets, webhooks
- [Memory and context](architecture/memory-and-context.md) — temporal memory search, `context_manifests`, replay
- [Security](architecture/security.md) — roles and permission matrix, authentication, isolation boundaries, secrets, threat model
- [Privacy and erasure](architecture/privacy-and-erasure.md) — PII data map, GDPR `ERASE`, Erasure Ledger, WORM audit
- [Observability](architecture/observability.md) — audit, reproducibility, telemetry
- [API contracts](architecture/api-contracts.md) — Cargo workspace layout, REST/WS/gRPC/MCP contracts

## Reference

- [PostgreSQL schema](reference/database/postgres-schema.sql)
- [XTDB schema](reference/database/xtdb-schema.sql)
- [Revision 7 review contracts](reference/review-r7.md)
- [Revision 7 review controls (R7-*)](reference/review-controls.md)
- [Open questions](reference/open-questions.md)
- [Sources and verification registry](reference/sources.md)

## Planning

- [Roadmap and gates](planning/roadmap.md)
- [Core launch gate report (XF-14)](spikes/XF-14.md) — Block 0 decisions, Q1/Q3/Q8/Q9 and Plan B1–B5 outcomes (historical report; decisions are synchronized into ADRs, architecture docs and open questions)
- [Traceability matrix](planning/traceability.md)
- [Spike and clearance evidence](spikes/README.md) — concise `docs/spikes/XF-<N>.md` verification reports; raw logs and evidence binaries are not committed
- [Risks and alternatives](planning/risks-and-alternatives.md)

## Architecture Decision Records

- [ADR index](adr/README.md)
