# Glossary and naming rules

This document is the canonical glossary of domain names for XFeat (see §5.1 and §5.2). Canonical names are fixed here and in the constants of `xfeat-core`.

## §5.1 Unified naming style (full words without abbreviations)

To eliminate discrepancies between XTDB, PostgreSQL, Rust types, JSON/CBOR/Protobuf, REST, MCP, S3 keys, and audit, the project enforces a strict rule of **full canonical names without abbreviations**:

1. **Single glossary:** canonical names are fixed in `docs/glossary.md` and in constants of `xfeat-core`.
2. **The same name in every layer:** XTDB fields, PostgreSQL tables and columns, indexes and constraints, JSON/CBOR/Protobuf fields, REST paths, MCP tool names, audit events and S3 keys use the same full root:
   - `organizations`, `organization_id`, `parent_organization_id`, `organization_memberships`, `organization_membership_projects`, `organization_user_profiles`, `organization_owner`, `organization_admin`, `organization_<uuid_with_underscores>` (the XTDB database name with `-` replaced by `_`), `organizations/<organization_id>/...` (S3 prefix with the full UUID), `app.organization_id` (signed transaction-local field of the TenantTx envelope; is not an authority by itself).
   - `projection_projects`, `projection_tasks`, `projection_runs`, `projection_memory_entries`, `projection_repositories`, `projection_agent_profiles` (no `proj_*`).
   - `repositories`, `repository_id`, `repository_dependencies`, `default_repositories_json`, `workspace_repositories_json`, `owned_repository_ids`, `repository_bindings_json`, MCP: `repository.catalog_search`, `repository.request_access`, `repository.read_file`, `repository.grep`.
   - `change_sets`, `change_set_id`, `change_set_tasks` in the database and JSON; `ChangeSet` in Rust types; `/v1/change-sets` and `/v1/tasks/{id}/change-sets` in REST.
   - `owner_team_id` (UUID referencing `teams`) — everywhere for referencing the owner team (including `projects`, `repositories`, `agents`, `projection_projects`, `projection_repositories`, `projection_agent_profiles`); `owner_team_slug` is allowed only as a separate denormalized field for display.
   - **Separation of user identifier domains (strict typing in `xfeat-core`):**
     - **`UserId`** (fields `*_user_id`: `user_id`, `owner_user_id`, `updated_by_user_id`, `granted_by_user_id`, `created_by_user_id`, `requested_by_user_id`) — the global identifier from `users.id`, used **exclusively in PostgreSQL IAM/operational tables**.
     - **`OrganizationMemberId`** (fields `*_organization_member_id`: `created_by_organization_member_id`, `triggered_by_organization_member_id`, `decided_by_organization_member_id`, `source_organization_member_id`; and also the polymorphic field `actor_id` in `domain_events`/`audit_events` when `actor_type = 'organization_member'`) — an opaque per-organization UUIDv7 from `organization_user_profiles`, used **throughout the XTDB domain, `audit_events` and `run_queue`**. Mapping `UserId ↔ OrganizationMemberId` is performed exclusively at the `xfeat-server` boundary via `organization_user_profiles WHERE NOT is_erased`. (The roster of team leads is stored in PG `team_memberships`.)
   - Single dictionary `agent_runtime_kind`: `claude_code_cli`, `codex_cli`, `opencode_cli`, `pi_cli`, `antigravity_cli`, `acp_generic`, `mock_deterministic` — strictly with the name `agent_runtime_kind` in `agents`, `worker_nodes`, `run_queue` and `node_selector` (priority is given to `agents.agent_runtime_kind`; specifying a different value in `tasks.node_selector_json` is rejected with `422`).
   - Status mapping `runs` (XTDB) ↔ `run_queue` (PG): `queued → ready`; `leased`/`running → leased`; `waiting_human → paused_waiting_human`; `succeeded`/`failed`/`cancelled`/`timed_out → completed` (when `max_attempts` is exhausted — `dead_letter`).
   - References to secrets in the database, policies and grants use **`secret_id` (UUID)** (`allowed_secret_ids`, `auth_secret_id`, `signing_secret_id`, `secret_proxy_bindings[].secret_id`); in `context_manifests` the fields `secret_ids_bound` and displayable `secret_names_bound` are recorded (values are never passed into the sandbox).
3. **CI prohibition (`mise run lint:naming`):** forbidden domain abbreviations (`\borg_id\b`, `\borg_owner\b`, `\borg_admin\b`, `\borg_memberships\b`, `\bproj_[a-z]`, `\brepo_id\b`, `\brepo_dependencies\b`, `\brepo_bindings_json\b`, `\bchangesets\b`, `\brepo\.`) are checked in CI with word boundaries (without affecting `projection_*`). Standard technical abbreviations (`id`, `uuid`, `url`, `dsn`, `cert`, `ip`, `hmac`, `dek`, `kek`, `s3`, `json`, `cbor`, `jwt`, `mtls`, `tls`, `ssh`, `pty`, `oci`, `dag`, `rls`, `fts`, `hnsw`, `rrf`, `worm`, `gdpr`) are part of an explicit allowlist.
4. **Russian language of documentation:** in requirement texts, full words are written — "organization", "project", "repository", "change set" — without the clipped forms "org", "repa", "repo" (the corresponding shortened Russian forms are forbidden; see §5.1.6).

### §5.1.1 Canonical name roots by layer

| Layer                  | Canonical names                                                                                                                                                                                                                                                                                              |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Organization & tenancy | `organizations`, `organization_id`, `parent_organization_id`, `organization_memberships`, `organization_membership_projects`, `organization_user_profiles`, `organization_owner`, `organization_admin`, `organization_<uuid_with_underscores>`, `organizations/<organization_id>/...`, `app.organization_id` |
| Read projections       | `projection_projects`, `projection_tasks`, `projection_runs`, `projection_memory_entries`, `projection_repositories`, `projection_agent_profiles` (no `proj_*`)                                                                                                                                              |
| Repositories           | `repositories`, `repository_id`, `repository_dependencies`, `default_repositories_json`, `workspace_repositories_json`, `owned_repository_ids`, `repository_bindings_json`                                                                                                                                   |
| MCP tools              | `repository.catalog_search`, `repository.request_access`, `repository.read_file`, `repository.grep`                                                                                                                                                                                                          |
| Change sets            | DB/JSON: `change_sets`, `change_set_id`, `change_set_tasks`; Rust types: `ChangeSet`; REST: `/v1/change-sets`, `/v1/tasks/{id}/change-sets`                                                                                                                                                                  |
| Team ownership         | `owner_team_id` (UUID referencing `teams`) everywhere; `owner_team_slug` only as a separate denormalized display field                                                                                                                                                                                       |
| Secrets                | `secret_id` (UUID) in `allowed_secret_ids`, `auth_secret_id`, `signing_secret_id`, `secret_proxy_bindings[].secret_id`; in `context_manifests`: `secret_ids_bound`, `secret_names_bound` (values never passed into the sandbox)                                                                              |

### §5.1.2 Identifier domains: `UserId` vs `OrganizationMemberId`

| Identifier             | Fields                                                                                                                                                                                                                                                                           | Source                                                           | Allowed scope                                                  |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------- | -------------------------------------------------------------- |
| `UserId`               | `*_user_id`: `user_id`, `owner_user_id`, `updated_by_user_id`, `granted_by_user_id`, `created_by_user_id`, `requested_by_user_id`                                                                                                                                                | Global `users.id`                                                | **Exclusively PostgreSQL IAM/operational tables**              |
| `OrganizationMemberId` | `*_organization_member_id`: `created_by_organization_member_id`, `triggered_by_organization_member_id`, `decided_by_organization_member_id`, `source_organization_member_id`; polymorphic `actor_id` in `domain_events`/`audit_events` when `actor_type = 'organization_member'` | Opaque per-organization UUIDv7 from `organization_user_profiles` | **Throughout the XTDB domain, `audit_events` and `run_queue`** |

- Mapping `UserId ↔ OrganizationMemberId` is performed exclusively at the `xfeat-server` boundary via `organization_user_profiles WHERE NOT is_erased`.
- The roster of team leads is stored in PG `team_memberships`.

### §5.1.3 `agent_runtime_kind` dictionary

Strictly named `agent_runtime_kind` in `agents`, `worker_nodes`, `run_queue` and `node_selector`:

- `claude_code_cli`
- `codex_cli`
- `opencode_cli`
- `pi_cli`
- `antigravity_cli`
- `acp_generic`
- `mock_deterministic`

Priority is given to `agents.agent_runtime_kind`; specifying a different value in `tasks.node_selector_json` is rejected with `422`.

### §5.1.4 Status mapping `runs` (XTDB) ↔ `run_queue` (PG)

| `runs.status` (XTDB) | `run_queue.status` (PG)                                        |
| -------------------- | -------------------------------------------------------------- |
| `queued`             | `ready`                                                        |
| `leased`             | `leased`                                                       |
| `running`            | `leased`                                                       |
| `waiting_human`      | `paused_waiting_human`                                         |
| `succeeded`          | `completed`                                                    |
| `failed`             | `completed`                                                    |
| `cancelled`          | `completed`                                                    |
| `timed_out`          | `completed` (when `max_attempts` is exhausted — `dead_letter`) |

### §5.1.5 CI naming lint

`mise run lint:naming` checks, with word boundaries (without affecting `projection_*`), that the following forbidden domain abbreviations do not occur:

- `\borg_id\b`
- `\borg_owner\b`
- `\borg_admin\b`
- `\borg_memberships\b`
- `\bproj_[a-z]`
- `\brepo_id\b`
- `\brepo_dependencies\b`
- `\brepo_bindings_json\b`
- `\bchangesets\b`
- `\brepo\.`

Explicit allowlist of standard technical abbreviations:

`id`, `uuid`, `url`, `dsn`, `cert`, `ip`, `hmac`, `dek`, `kek`, `s3`, `json`, `cbor`, `jwt`, `mtls`, `tls`, `ssh`, `pty`, `oci`, `dag`, `rls`, `fts`, `hnsw`, `rrf`, `worm`, `gdpr`

### §5.1.6 Russian-language documentation

In requirement texts, full words are written — "organization", "project", "repository", "change set" — without the clipped forms "org", "repa"/"repo" (the shortened Russian forms of the same words are likewise forbidden).

## §5.2 Identifiers

All entities use **UUIDv7** (`uuid` with the `v7` feature) — monotonically sortable by creation time.

---

Source: XFeat technical specification v1, revision 7 (2026-12-26).
