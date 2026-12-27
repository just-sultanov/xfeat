# Domain model and lifecycle

This document covers the task lifecycle and DAG cycle protection (§6.1) and gives an overview of the canonical XTDB entities (§5.3). The full canonical record schema lives in [`./reference/database/xtdb-schema.sql`](./reference/database/xtdb-schema.sql); naming rules and the glossary are in [`./glossary.md`](./glossary.md).

## §6.1 Task lifecycle and DAG cycle protection

```mermaid
stateDiagram-v2
    [*] --> draft
    draft --> ready : All dependencies done / no dependencies
    draft --> blocked : Unfinished dependencies exist
    blocked --> ready : All dependencies transitioned to done
    ready --> in_progress : Run created and started
    in_progress --> in_review : Run completed, human review required
    in_progress --> done : Run completed, auto-acceptance passed
    in_progress --> blocked : External blocker / new dependency detected
    in_progress --> failed : Attempts exhausted (dead_letter) or timed_out
    in_progress --> failed : Agent failure / business error (including a rejected approval)
    failed --> ready : Manual restart by the user
    in_review --> done : Approved by the user
    in_review --> ready : Returned for rework
    draft --> cancelled
    ready --> cancelled
    blocked --> cancelled
    in_progress --> cancelled : Cancellation of the active Run
    in_review --> cancelled
    failed --> cancelled
```

### Task statuses

`tasks.status IN ('draft','ready','in_progress','blocked','in_review','failed','done','cancelled')` (§5.3).

### Semantics of `attempt`, `max_attempts`, `failed` and `dead_letter` (separation of failures)

- **Infrastructure failure** (worker crash/exit, `run_lease_ttl` expiry, OOM/hypervisor failure of the sandbox): `LeaseReaper` increments `attempt = attempt + 1`. If `attempt < max_attempts`, `run_queue.status` returns to `ready` with exponential backoff (`5s * 2^(attempt-1)`), and the task remains in `in_progress`. If `attempt >= max_attempts`, `run_queue.status = 'dead_letter'`, XTDB records `runs.status = 'timed_out'` and `tasks.status = 'failed'`.
- **Agent failure / business error** (non-zero `exit_code` of the CLI agent, `SandboxPolicy` violation, rejection of a mandatory `approval`): by default (`retry_on_agent_error = false`) it is **not** retried automatically; `runs.status = 'failed'`, `run_queue.status = 'completed'`, `tasks.status = 'failed'`. If `retry_on_agent_error = true` is explicitly enabled on the task, the agent failure is handled by the same retry loop as an infrastructure failure (`attempt = attempt + 1`; when `attempt < max_attempts` — `runs.status = 'queued'`, `run_queue.status = 'ready'` with backoff `5s * 2^(attempt-1)`, `tasks.status` remains `in_progress`; when `attempt >= max_attempts` — `run_queue.status = 'dead_letter'`, `runs.status = 'timed_out'`, `tasks.status = 'failed'`). A human can manually return the task to `ready` (`failed → ready`) for a new run.

### DAG protection against concurrent cycles

Cross-project dependencies in `task_dependencies` are forbidden (`blocked_by_task.project_id == task.project_id`). Because XTDB 2.x SQL does not support `WITH RECURSIVE`, adding a dependency `(task_id, blocked_by_task_id)` reads `dag_versions` (`project:<project_id>`) and the project's edges in one XTDB snapshot, checks in the memory of the Control Plane that there is no back path, and commits the new edge with an optimistic CAS on `dag_versions.version` (`ASSERT EXISTS ...` + `version = version + 1`, retry with backoff on conflict — without holding a PG transaction across XTDB RPC). An attempt to create a cycle returns `422 Unprocessable Entity`.

## §5.3 Canonical XTDB 2.2.1 schema — entity overview

Full normative record examples, `INSERT ... RECORDS` documents and the verbatim SQL header are in [`./reference/database/xtdb-schema.sql`](./reference/database/xtdb-schema.sql).

### Database naming and isolation

- The isolated organization database is named `organization_<uuid_with_underscores>` (the organization UUID with `-` replaced by `_`); e.g. `organization_0193f1a0_0000_7000_8000_000000000001`.
- `ATTACH DATABASE` always uses the **FULL UUID** in path/prefix to exclude a UUIDv7 collision.
- `!Local` is used in the lightweight single profile (single-node, without Kafka); in the team cluster and for DR a replicated log is used, e.g. Kafka (`!Kafka` with separate topics per database).
- In `shared_cluster`, isolation is provided by the `XtdbClient` validator or an external pgwire router with a database allowlist; for physical isolation a `dedicated_cluster` is used.
- The content of `$$...$$` must be valid YAML; for `storage: !Remote`, `diskCache` is mandatory.
- The `ATTACH DATABASE` example is marked `[REQUIRES VERIFICATION — XTDB starting spike (XF-2)]`.
- S3 prefix: `organizations/<organization_id>/...` (full UUID).

### Types note (XTDB 2.2)

For readability of the examples, nested structures are shown as JSON strings `*_json`; however, native XTDB 2.2 arrays/documents for `allowed_project_ids`, `allowed_team_ids`, `secret_ids_bound`, `secret_names_bound`, `allowed_caller_project_ids`, `allowed_organization_member_ids` and `tags` are verified on spike `XF-2`, where the single serialization and query format is fixed. In the examples, `organization_member_id = 0193f1a0-4100-7000-8000-000000000001` is deliberately different from the global PG `users.id = 0193f1a0-4000-7000-8000-000000000001`.

### Privacy note (GDPR / WORM)

In all subject fields in XTDB and `audit_events`, it is NOT the global `users.id` (PG) that is stored, but the per-organization opaque `organization_member_id` (`OrganizationMemberId` type from `organization_user_profiles`, e.g. `0193f1a0-4100-...` with `users.id = 0193f1a0-4000-...`). On GDPR ERASE, destruction of the binding (`user_id <-> organization_member_id`) and `pseudonym_salt` in PG reduces direct linkability, but does NOT prove anonymization of XTDB/WORM S3 records; UUID/HMAC/metadata combinations remain potentially pseudonymous personal data until privacy/legal assessment.

### Entities

| Entity (`_id`) | Purpose | Key statuses / enums / constraints |
| --- | --- | --- |
| `projects` | Project domain entity with a project-level `SandboxPolicy` and lifecycle | `status IN ('active', 'archived')`; `require_attested_sandbox: true` forbids routing project tasks to unattested `personal_local` nodes; `SandboxPolicy` merge: `organization -> project -> agent` works strictly as strengthening (floor) — a child level cannot weaken the parent's `required_isolation_tier`, `egress_allowlist` or resource limits; `slug` unique in the DML transaction (`ASSERT NOT EXISTS (...)`, `409 Conflict`); `owner_team_id`; `created_by_organization_member_id` |
| `idempotency_records` | Transactional idempotency of domain mutations in XTDB without dual write with PG | `_id = 'sha256:' \|\| hex(sha256(organization_id \|\| ':' \|\| principal_id \|\| ':' \|\| method \|\| ':' \|\| path \|\| ':' \|\| idempotency_key))`; fields `request_hash`, `result_entity_type`, `result_entity_id`, `response_status`, `response_body_json`, `expires_at` |
| `tasks` | Task | `status IN ('draft','ready','in_progress','blocked','in_review','failed','done','cancelled')`; `priority`; `assigned_agent_id`; `node_selector_json`; `retry_on_agent_error: false` (when `true`, agent failure is retried via the retry loop `attempt++`/backoff up to `max_attempts`; default `false`); `created_by_organization_member_id`; `version`; `parent_task_id` |
| `task_dependencies` | Acyclic DAG of task dependencies; path check in the transaction that adds the edge | `_id = '<task_id>:<blocked_by_task_id>'`; `task_id`, `blocked_by_task_id`; cross-project dependencies forbidden (`blocked_by_task.project_id == task.project_id`) |
| `teams` | Engineering teams of the organization | Optional `parent_team_id` hierarchy up to 5 levels without cycles (`NULL` = root; `depth <= 4`); `slug` unique; `default_skill_bundles_json` inherited by child teams top-down; `approval_escalation_timeout_sec` — optional timeout for approval escalation to `team_role = 'lead'` of the parent team; full member/lead roster is in PG IAM SSoT `team_memberships(organization_id, team_id, user_id, team_role IN ('lead', 'member'))` |
| `skill_bundles` | Versioned bundles of `SKILL.md` / APM skills | `slug`, `version` unique as `(slug, version)`; `owner_team_id`; `bundle_s3_key`, `bundle_sha256`, `bundle_size_bytes` |
| `agents` | Team agent profiles / harnesses | `project_id` optional (`NULL` = team-wide multi-project profile, UUID = profile bound to a specific project); `agent_runtime_kind IN ('claude_code_cli','codex_cli','opencode_cli','pi_cli','antigravity_cli','acp_generic','mock_deterministic')`; `delegation_policy IN ('auto_accept','require_team_approval','team_only')`; `allowed_caller_project_ids` — mandatory allowlist of calling projects when `delegation_policy = 'auto_accept'`; `owner_team_id`; `node_selector_json`; `sandbox_policy_json`; `skills_refs_json`; `default_repositories_json`; `is_active` |
| `runs` | Run | `status IN ('queued','leased','running','waiting_human','succeeded','failed','cancelled','timed_out')`; `triggered_by_organization_member_id`; `selected_sandbox_runtime` fixed by the server at `ClaimRun` per `required_isolation_tier`; `effective_node_selector_json` — merged and validated selector snapshot (`parent_organization -> organization -> project -> agent -> task`) carried by the Projector into `run_queue`; `execution_mode IN ('remote_team','hybrid_local_node','standalone_local')`; `replay_mode IN (NULL,'frozen_context','fresh_context')`; `source_erased` (true if the source artifact/personal data for replay was deleted by GDPR ERASE); `fencing_token`; `snapshot_system_time`/`snapshot_valid_time`/`snapshot_tx_id` fixed in `PrepareRunContext` (before retrieval); `context_manifest_id` finalized in `PrepareRunContext` before the agent starts; `workspace_snapshot_s3_key` — full archive of `/workspace/rw` + transcript on `waiting_human` pause |
| `run_transitions` | Journal of run transition idempotency in XTDB; guarantees retry of T1 even after T2 | `_id = '<run_id>:<transition_id>'`; `from_status`, `to_status`, `resulting_fencing_token`, `response_json` |
| `context_manifests` | Immutable `RunInputManifest`; exactly one manifest per `run_id` | `_id = run_id` (deterministic PK excluding duplicates); on insert additionally `ASSERT NOT EXISTS (SELECT 1 FROM context_manifests WHERE _id = $run_id)`; `snapshot_system_time`, `snapshot_tx_id`, `snapshot_valid_time`, `task_version`, `agent_profile_version`; `skill_bundles_pinned_json` — explicit pinned S3 keys of all applied skills (including those inherited along the team tree); `agent_config_snapshot_s3_key` — immutable agent config snapshot for `frozen_context` replay; `required_isolation_tier IN ('microvm','userspace_kernel')`; `selected_sandbox_runtime IN ('kata','gvisor','libkrun','docker_sandbox','podman_microvm','windows_whp')` (same name as `runs.selected_sandbox_runtime`); `sandbox_attestation_status IN ('operator_managed','attested','unattested')`; `effective_sandbox_policy_s3_key` — immutable snapshot of the resulting `SandboxPolicy`; `workspace_repositories_json` — branch name computed as `agent/<task_id>/<run_id>/<current_attempt>/<branch_repository_token>` using the current `run_queue.attempt`, base-commit bundle recorded by the `context_manifest_events(workspace_base_bundle_registered)` event; `secret_ids_bound` and `secret_names_bound` — only IDs and display names of secrets bound to the Egress Proxy / Git gateway (values never enter the sandbox); `sandbox_image_digest`; `memory_refs_json`; `prompt_bundle_*` |
| `context_manifest_events` | Append-only journal of dynamic context extensions (JIT repositories, node change on resume, approvals) | `event_kind IN ('jit_repository_attached','approval_granted','budget_extended','run_node_reassigned','workspace_base_bundle_registered')`; linked to `run_id` and `context_manifest_id`; `payload_json` |
| `approvals` | Trusted server-side approval requests; created ONLY by the Control Plane | `approval_kind IN ('repository_access_ro','repository_access_rw','delegation_accept','budget_extension','protected_action')`; `status IN ('pending','approved','rejected','expired')`; `project_id` — project of the launching run; `target_project_id` — target project of the resource (for the approver's RBAC check); `owner_team_id` — owner team of the resource/approval; `escalated_to_team_id` — UUID of the parent team during escalation along the `teams.parent_team_id` tree; `escalation_level` — number of escalation steps up the team tree; `escalated_at` updated atomically on escalation, deadline = `COALESCE(escalated_at, created_at) + approval_escalation_timeout_sec`; `decided_by_organization_member_id`; `context_sha256`; `expires_at` |
| `memory_entries` | Agent memory entries | `scope IN ('run','task','project','organization')`; `kind IN ('fact','decision','procedure','constraint','lesson')`; `status IN ('candidate','active','superseded','archived')` (physical deletion is performed via ERASE; accounting of deleted entries is in PG `erasure_tombstones`); `acl_visibility IN ('organization_members','project_members','team_scoped','explicit_members')`; `project_id` NULL for `scope='organization'`; `task_id` mandatory for `scope='task'` (ACL key); `run_id` mandatory for `scope='run'` (ACL key); `source_run_id` — provenance only, the ACL filter for `scope='run'` uses the separate `run_id` field; `source_organization_member_id`; `allowed_team_ids`; `allowed_organization_member_ids`; `_valid_from` |
| `repositories` | Catalog of the organization's repositories | `slug` unique; `owner_team_id`; `auth_secret_id` — reference to `secrets.id` in PG (instead of an ambiguous name); `visibility IN ('organization_public_ro','project_scoped','team_scoped')`; `allowed_project_ids` — projects entitled to access the repository; `access_policy IN ('auto_ro','auto_rw','approval_ro','approval_rw')` where `auto_rw` is only for its own project/team; `tags` |
| `repository_dependencies` | Dependency graph between repositories for ChangeSet merge order | `_id = '<repository_id>:<depends_on_repository_id>'`; `repository_id`, `depends_on_repository_id`; `dependency_kind IN ('build_time','runtime','contract')` |
| `products` | Grouping of repositories into products (many-to-many) | `slug` unique; `repository_bindings_json`; `meta_source_url` |
| `change_sets` | Unified multi-repository change set; linked to tasks via `change_set_tasks` | `status IN ('open','ready_for_review','partially_merged','merged','closed')`; `project_id`, `root_task_id`, `entries_json`; project RBAC for `/v1/change-sets/{id}` is checked against the `project_id` of the root task + rights to the projects of linked subtasks |
| `change_set_tasks` | Many-to-many relation between the shared `ChangeSet` and delegated subtasks | `_id = '<change_set_id>:<task_id>'`; `change_set_id`, `task_id` |
| `domain_events` | Domain events, including A2UI surfaces and user actions | `entity_type`, `entity_id`, `event_type`, `actor_type`, `actor_id` — `OrganizationMemberId` (not the global `users.id`) when `actor_type = 'organization_member'`; `payload_json` — the Projector reads the full `runs` document from the same XTDB snapshot `FOR SYSTEM_TIME AS OF $tx_system_time` |
| `audit_events` | Append-only audit events | `actor_type`, `actor_id` (`OrganizationMemberId`); `action`, `resource_type`, `resource_id`, `decision`; `client_ip_hmac` — HMAC-SHA256 with a rotating key (not an unsalted hash, protection against IPv4 enumeration); `metadata_json` — strictly typed schema WITHOUT free text or personal data. Written strictly append-only WITHOUT a synchronous serialization point: `audit_chain_heads` was removed from the hot path of domain transactions to exclude write contention and a flood of ASSERT rollbacks. Sequential chaining of the hash chain (`prev_hash -> event_hash`) and the Ed25519 signature are performed in `WormAuditExporter` in deterministic order (`tx_id`, `_id`) when exporting segments to the WORM bucket `xfeat-audit-worm` |
| `dag_versions` | Optimistic CAS version counter of dependency graphs in XTDB to protect the DAG from cycles without a PG lock | `_id` = `project:<project_id>` \| `repositories:<organization_id>` \| `teams:<organization_id>`; rows are created in the same XTDB transaction when a project/organization is created with `version = 0`; `version` |

### XTDB 2.2 constraints (normative)

XTDB 2.2 has no secondary indexes and no `UNIQUE` except `_id`, therefore:

1. Hot point reads (`context_manifests` by `_id = run_id`, `run_transitions` by `_id = run_id || ':' || transition_id`) go by key, while other lookups by `run_id`/`project_id` are scans within the organization database.
2. Uniqueness of natural keys (`projects.slug`, `repositories.slug`, `products.slug`, `teams.slug`, `skill_bundles(slug, version)`) is checked in the same DML transaction via `ASSERT NOT EXISTS (...)` with `409 Conflict` (XTDB DML transactions are serialized), otherwise the `Projector` will get a `UNIQUE` conflict in PG.
3. `memory_entries` fills `project_id`/`task_id`/`run_id` according to `scope` (`organization` — all NULL; `project` — only `project_id`; `task` — `task_id` is mandatory; `run` — `run_id` is mandatory).

---

Source: XFeat technical specification v1, revision 7 (2026-12-26).
