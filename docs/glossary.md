# Glossary and naming rules

This document is the canonical glossary of domain names for XFeat (see §5.1 and §5.2). Canonical names are fixed here and in the constants of `xfeat-core`.

## §5.1 Unified naming style (full words without abbreviations)

To eliminate discrepancies between XTDB, PostgreSQL, Rust types, JSON/CBOR/Protobuf, REST, MCP, S3 keys, and audit, the project enforces a strict rule of **full canonical names without ad-hoc abbreviations**:

1. **Single glossary:** canonical names are fixed in `docs/glossary.md` and in constants of `xfeat-core`.
2. **The same name in every layer:** XTDB fields, PostgreSQL tables and columns, indexes and constraints, JSON/CBOR/Protobuf fields, REST paths, MCP tool names, audit events and S3 keys use the same full root. Field names do not encode format or serialization suffixes: do not add `_md` or `_json` (write `description`/`content` and documented Markdown semantics; write `payload`, `policy`, `metadata`, `skill_bundles_pinned`, `memory_references` and document JSON-encoded storage separately). Do not abbreviate `ref`/`refs`: use `reference`/`references` (Git wire `refs/...`, `refname`, `refspec` and `oid` are exempt). Short local Rust names are allowed only for `ctx`, `dir`, `env` and `arg` (`args`); `cx` is forbidden and must be `ctx`. Other local names are full words (`error`, `buffer`, `message`, `length`, `index`, `result`, `parameters`, `address`); public APIs and DB/JSON/Protobuf fields use full names (`context`, `directory`, `environment`, `argument`).
   - `organizations`, `organization_id`, `parent_organization_id`, `organization_memberships`, `organization_membership_projects`, `organization_user_profiles`, `organization_owner`, `organization_admin`, `organization_member`, `organization_auditor`, `organization_<uuid_with_underscores>` (the database name `organization_` plus the organization UUID with `-` replaced by `_`; `<uuid_with_underscores>` is the underscored UUID), `organizations/<organization_id>/...` (S3 prefix with the full UUID), `app.organization_id` (signed transaction-local field of the TenantTx envelope; is not an authority by itself).
   - `projection_projects`, `projection_tasks`, `projection_runs`, `projection_memory_entries`, `projection_repositories`, `projection_agent_profiles` (no `proj_*`).
   - `repositories`, `repository_id`, `repository_dependencies`, `default_repositories`, `workspace_repositories`, `owned_repository_ids`, `repository_bindings`, MCP: `repository.catalog_search`, `repository.request_access`, `repository.read_file`, `repository.grep`.
   - `change_sets`, `change_set_id`, `change_set_tasks` in the database and JSON; `ChangeSet` in Rust types; `/v1/change-sets` and `/v1/tasks/{task_id}/change-sets` in REST.
   - `owner_team_id` (UUID referencing `teams`) — everywhere for referencing the owner team (including `projects`, `repositories`, `agents`, `projection_projects`, `projection_repositories`, `projection_agent_profiles`); `owner_team_slug` is allowed only as a separate denormalized field for display.
   - **Separation of user identifier domains (strict typing in `xfeat-core`):**
     - **`UserId`** (fields `*_user_id`: `user_id`, `owner_user_id`, `updated_by_user_id`, `granted_by_user_id`, `created_by_user_id`, `requested_by_user_id`) — the global identifier from `users.id`, used **exclusively in PostgreSQL IAM/operational tables**.
     - **`OrganizationMemberId`** (fields `*_organization_member_id`: `created_by_organization_member_id`, `triggered_by_organization_member_id`, `decided_by_organization_member_id`, `source_organization_member_id`; and also the polymorphic field `actor_id` in `domain_events`/`audit_events` when `actor_type = 'organization_member'`) — an opaque per-organization UUIDv7 from `organization_user_profiles`, used **throughout the XTDB domain, `audit_events` and `run_queue`**. Mapping `UserId ↔ OrganizationMemberId` is performed exclusively at the `xfeat-server` boundary via `organization_user_profiles WHERE NOT is_erased`. (The roster of team leads is stored in PG `team_memberships`.)
   - Single dictionary `agent_runtime_kind`: `claude_code_cli`, `codex_cli`, `opencode_cli`, `pi_cli`, `antigravity_cli`, `acp_generic`, `mock_deterministic` — strictly with the name `agent_runtime_kind` in `agents`, `worker_nodes`, `run_queue` and `node_selector` (priority is given to `agents.agent_runtime_kind`; specifying a different value in `tasks.node_selector` is rejected with `422`).
   - Status mapping `runs` (XTDB) ↔ `run_queue` (PG): `queued → ready`; `leased`/`running → leased`; `waiting_human → paused_waiting_human`; `succeeded`/`failed`/`cancelled`/`timed_out → completed` (when `max_attempts` is exhausted — `dead_letter`).
   - Organization and project role names are canonical and domain-prefixed and are never shortened to bare `owner`/`admin`/`member`/`auditor`/`viewer` in contracts or docs: organization roles are `organization_owner`, `organization_admin`, `organization_member`, `organization_auditor`; project roles are `project_admin`, `project_member`, `project_viewer` (the `project_viewer` role exists only at the project level). Team roles use the domain-prefixed `team_role` values `team_lead` and `team_member`. `owner_team_id`, `owner_user_id` and `owner_team_slug` are field names, not role names.
   - References to secrets in the database, policies and grants use **`secret_id` (UUID)** (`allowed_secret_ids`, `auth_secret_id`, `signing_secret_id`, `secret_proxy_bindings[].secret_id`); in `context_manifests` the fields `secret_ids_bound` and displayable `secret_names_bound` are recorded (values are never passed into the sandbox).
3. **Enforced token prohibition (`mise run typos:lint`):** `typos` is configured by `_typos.toml` to reject short domain tokens, British spellings and the `cx` shorthand and to suggest canonical replacements. It splits identifiers into words on separators and camelCase/PascalCase boundaries and compares words case-insensitively, so `organization`, `projection`, `projector`, `report` and `repositories` are unaffected (word tokenization, not an exclusion) while `OrgProjectionReport`, `org_a_id`, `changeset_id`, `cx` and `ORG` fail. `[default.extend-words]` maps `org`/`orgs`, `repo`/`repos`, `proj`/`projs`, `changeset`/`changesets` and `cx` -> `ctx`; maps `organisation`/`organisations` and `sanitisation` to their canonical forms; maps British spellings (`authorisation`, `pseudonymisation`, `anonymisation`, `minimisation`, `catalogue`, `licence`, `licences`, `fulfilment`, `analogue`/`analogues`, `artefact`/`artefacts`) to American spellings; and records identity entries for `rto`, `rpo` and `edn`. Punctuation-based conventions (no `_md`/`_json` suffixes, `ref`/`refs` -> `reference`/`references`) and the local-shorthand allowlist (`ctx`, `dir`, `env`, `arg`/`args` only; other local names are full words, and public APIs and DB/JSON/Protobuf fields use full names such as `context`, `directory`, `environment`, `argument`) are review rules because `typos` splits identifiers into words and cannot safely flag `ref` (Rust keyword) or `_json` (library/format names) as standalone words. `typos` also skips tokens that span `/` (path-like strings such as `repo/src` or `org/user`), so those remain review rules. Standard technical abbreviations (`id`, `uuid`, `url`, `dsn`, `cert`, `ip`, `hmac`, `dek`, `kek`, `s3`, `json`, `cbor`, `jwt`, `mtls`, `tls`, `ssh`, `pty`, `oci`, `dag`, `rls`, `fts`, `hnsw`, `rrf`, `worm`, `gdpr`, `pg`, `tx`, `ws`, `os`, `arch`, `ro`, `rw`, `seq`, `ts_ms`, `cols`, `sec`, `mb`, `uid`, `gid`, `rootfs`, `env`, `rto`, `rpo`, `edn`) are not configured as corrections: the glossary technical-abbreviation allowlist is a review rule and is not encoded in `_typos.toml` except the identity entries `rto`, `rpo` and `edn`. Git technical terms `refs/...`, `refname`, `refspec` and `oid` stay as written. `ctx`, `dir`, `env` and `arg` are the only allowed local short names; `cx` is machine-enforced to `ctx`.
4. **Russian language of documentation:** in requirement texts, full words are written — "organization", "project", "repository", "change set" — without the clipped forms "org", "repa", "repo" (the corresponding shortened Russian forms are forbidden; see §5.1.6).

### §5.1.1 Canonical name roots by layer

| Layer                  | Canonical names                                                                                                                                                                                                                                                                                                                                             |
| ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Organization & tenancy | `organizations`, `organization_id`, `parent_organization_id`, `organization_memberships`, `organization_membership_projects`, `organization_user_profiles`, `organization_owner`, `organization_admin`, `organization_member`, `organization_auditor`, `organization_<uuid_with_underscores>`, `organizations/<organization_id>/...`, `app.organization_id` |
| Read projections       | `projection_projects`, `projection_tasks`, `projection_runs`, `projection_memory_entries`, `projection_repositories`, `projection_agent_profiles` (no `proj_*`)                                                                                                                                                                                             |
| Repositories           | `repositories`, `repository_id`, `repository_dependencies`, `default_repositories`, `workspace_repositories`, `owned_repository_ids`, `repository_bindings`                                                                                                                                                                                                 |
| MCP tools              | `repository.catalog_search`, `repository.request_access`, `repository.read_file`, `repository.grep`                                                                                                                                                                                                                                                         |
| Change sets            | DB/JSON: `change_sets`, `change_set_id`, `change_set_tasks`; Rust types: `ChangeSet`; REST: `/v1/change-sets`, `/v1/tasks/{task_id}/change-sets`                                                                                                                                                                                                            |
| Team ownership         | `owner_team_id` (UUID referencing `teams`) everywhere; `owner_team_slug` only as a separate denormalized display field                                                                                                                                                                                                                                      |
| Secrets                | `secret_id` (UUID) in `allowed_secret_ids`, `auth_secret_id`, `signing_secret_id`, `secret_proxy_bindings[].secret_id`; in `context_manifests`: `secret_ids_bound`, `secret_names_bound` (values never passed into the sandbox)                                                                                                                             |
| Roles                  | Organization: `organization_owner`, `organization_admin`, `organization_member`, `organization_auditor`; project: `project_admin`, `project_member`, `project_viewer` (project-only)                                                                                                                                                                        |

### §5.1.2 Identifier domains: `UserId` vs `OrganizationMemberId`

| Identifier             | Fields                                                                                                                                                                                                                                                                           | Source                                                           | Allowed scope                                                  |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------- | -------------------------------------------------------------- |
| `UserId`               | `*_user_id`: `user_id`, `owner_user_id`, `updated_by_user_id`, `granted_by_user_id`, `created_by_user_id`, `requested_by_user_id`                                                                                                                                                | Global `users.id`                                                | **Exclusively PostgreSQL IAM/operational tables**              |
| `OrganizationMemberId` | `*_organization_member_id`: `created_by_organization_member_id`, `triggered_by_organization_member_id`, `decided_by_organization_member_id`, `source_organization_member_id`; polymorphic `actor_id` in `domain_events`/`audit_events` when `actor_type = 'organization_member'` | Opaque per-organization UUIDv7 from `organization_user_profiles` | **Throughout the XTDB domain, `audit_events` and `run_queue`** |

- Mapping `UserId ↔ OrganizationMemberId` is performed exclusively at the `xfeat-server` boundary via `organization_user_profiles WHERE NOT is_erased`.
- The roster of team leads is stored in PG `team_memberships`.
- `principal_id` namespaces: PG idempotency (`idempotency_keys`, `bootstrap_idempotency_keys`) uses `user:<user_id>`, `agent:<agent_id>` or `client:<id>`; XTDB `idempotency_records` uses `member:<organization_member_id>`.

### §5.1.3 `agent_runtime_kind` dictionary

Strictly named `agent_runtime_kind` in `agents`, `worker_nodes`, `run_queue` and `node_selector`:

- `claude_code_cli`
- `codex_cli`
- `opencode_cli`
- `pi_cli`
- `antigravity_cli`
- `acp_generic`
- `mock_deterministic`

Priority is given to `agents.agent_runtime_kind`; specifying a different value in `tasks.node_selector` is rejected with `422`.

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

`mise run typos:lint` is the canonical naming-lint task; it runs `typos --force-exclude .` with the rules in `_typos.toml`. The `[default.extend-words]` table maps short domain tokens (`org`, `orgs`, `repo`, `repos`, `proj`, `projs`, `changeset`, `changesets`) to the canonical words `organization`, `repository`, `project` and `change_set`, maps `cx` to `ctx`, maps `organisation`/`organisations`/`sanitisation` to `organization`/`organizations`/`sanitization`, maps British spellings (`authorisation`, `pseudonymisation`, `anonymisation`, `minimisation`, `catalogue`, `licence`, `licences`, `fulfilment`, `analogue`/`analogues`, `artefact`/`artefacts`) to American spellings, and records identity entries for `rto`, `rpo` and `edn`. Because `typos` checks words rather than raw substrings, `projection_*`, `projector`, `report`, `organization` and `repository` are not affected (word tokenization, not an exclusion). Slash-containing tokens (`repo/src`, `org/user`) are skipped by `typos` as path-like strings and are not checked.

`_typos.toml` ignores hostnames and URLs via `[default].extend-ignore-re` (covering `http`/`https`/`file`/`ssh`/`git` URLs, SCP-style `git@host:path` and `.org` hostnames) and exempts only the exact `` `repo`, `tooling` `` allowed-scope list sequence in `docs/process/issue-workflow.md` so the canonical repository-wide scope token is accepted while other `repo` occurrences remain flagged; it excludes lock files, generated assets, `.agents/**`, `.opencode/**`, `.apm-local/**`, `apm_modules/**`, `.plans/**`, historical ADR/spike records, `docs/glossary.md` and the config file itself via `[files].extend-exclude`. Both `mise run typos:lint` and the pre-commit/`hk check` hooks pass `--force-exclude`, so `[files].extend-exclude` is authoritative; hk exclude lists are only file-selection prefilters. The same configuration runs in `mise run typos:lint`, pre-commit and `hk check`/`hk lsp` diagnostics. `typos` scans repository files only and does not scan GitHub issue or pull request metadata or commit messages, so canonical names in those places are review rules per `docs/process/issue-workflow.md`.

Explicit allowlist of standard technical abbreviations:

`id`, `uuid`, `url`, `dsn`, `cert`, `ip`, `hmac`, `dek`, `kek`, `s3`, `json`, `cbor`, `jwt`, `mtls`, `tls`, `ssh`, `pty`, `oci`, `dag`, `rls`, `fts`, `hnsw`, `rrf`, `worm`, `gdpr`, `pg`, `tx`, `ws`, `os`, `arch`, `ro`, `rw`, `seq`, `ts_ms`, `cols`, `sec`, `mb`, `uid`, `gid`, `rootfs`, `env`, `rto`, `rpo`, `edn`

This allowlist is a review rule, not an encoded exclusion list; only `rto`, `rpo` and `edn` are present in `[default.extend-words]` as identity entries so `typos` accepts them as words. Git technical terms `refs/...`, `refname`, `refspec` and `oid` stay as written.

### §5.1.6 Russian-language documentation

In requirement texts, full words are written — "organization", "project", "repository", "change set" — without the clipped forms "org", "repa"/"repo" (the shortened Russian forms of the same words are likewise forbidden).

## §5.2 Identifiers

All entities use **UUIDv7** (`uuid` with the `v7` feature) — monotonically sortable by creation time.

---

Source: XFeat technical specification v1, revision 7 (2026-12-26).
