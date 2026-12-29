# ADR-0017: Uniform style of full names without abbreviations

- Status: Amended by ADR-0020
- Date: 2026-12-26
- Deciders: XFeat architecture (initial baseline)

## Context

Without a naming rule, identifiers diverge across XTDB, PostgreSQL, Rust types, JSON/CBOR/Protobuf, REST, MCP tools, S3 keys and audit events, forcing manual mappings and causing defects. XFeat therefore uses full canonical names without abbreviations everywhere, recorded in a single glossary (`docs/glossary.md`) and `xfeat-core` constants, with forbidden synonyms checked automatically in CI (`mise run lint:naming`) using word boundaries so that `projection_*` is not affected. A documented allowlist covers standard technical abbreviations (`id`, `uuid`, `url`, `dsn`, `cert`, `ip`, `hmac`, `dek`, `kek`, `s3`, `json`, `cbor`, `jwt`, `mtls`, `tls`, `ssh`, `pty`, `oci`, `dag`, `rls`, `fts`, `hnsw`, `rrf`, `worm`, `gdpr`).

## Decision

A unified glossary `docs/glossary.md`, end-to-end full names (`organization_id`, `repository_id`, `projection_*`, `change_sets`, `owner_team_id`) in all layers and automatic checking of forbidden synonyms in CI (`mise run lint:naming`).

## Consequences

- The same full root is used in XTDB fields, PostgreSQL tables and columns, indexes and constraints, JSON/CBOR/Protobuf fields, REST paths, MCP tool names, audit events and S3 keys (for example `organization_*`, `projection_*` with no `proj_*`, `repositories`, `change_sets`, `owner_team_id`).
- Forbidden domain abbreviations (`org_id`, `org_owner`, `org_admin`, `org_memberships`, `proj_<letter>`, `repo_id`, `repo_dependencies`, `repo_bindings_json`, `changesets`, `repo.`) fail CI through `mise run lint:naming`.
- Identifier domains are strictly typed in `xfeat-core`: `UserId` only in PostgreSQL IAM/operational tables; `OrganizationMemberId` throughout the XTDB domain, `audit_events` and `run_queue`, with mapping only at the `xfeat-server` boundary.
- Russian-language documentation uses full words (for example "organization", "project", "repository", "change set") without colloquial abbreviations.
- The naming check depends on `mise` tasks and the explicit allowlist of technical abbreviations.

## References

- Spec §0 "Key architectural decisions" summary table (Repository management (DevEx) and naming)
- Spec §5.1 (uniform naming style: full words without abbreviations), §5.2 (identifiers), §10.1 (`docs/glossary.md`, naming conventions)
- Related ADRs: ADR-0016, ADR-0015
