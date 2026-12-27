# ADR-0014: Multi-repository workspace, CoW materialization, JIT via MCP and `ChangeSet`

- Status: Accepted
- Date: 2026-12-26
- Deciders: XFeat architecture (initial baseline)

## Context

Organizations with 200+ repositories and multiple products need multi-repository work in the platform core: features spanning many repositories and teams without hand-built meta-repositories. Repositories must reach sandboxes quickly (1-2 s) without sharing the host `.git` for writes or letting the host run `git checkout`/hooks/filters inside a writable workspace (host RCE protection). Access to `ro` and `rw` repositories must be visible and controllable: read access is requested just in time, while write access requires a server-side approval. Multi-repository changes and delegated subtasks must be reviewed and merged together in dependency order. The main operational risks are managing the node disk cache of mirror repositories and synchronizing the merge order of related merge requests.

## Decision

Catalog `repositories` + `products` + `repository_dependencies`; CoW materialization without host `.git`; `git push` control in the Git gateway; dynamic events in `context_manifest_events`; many-to-many `change_sets` ↔ `change_set_tasks`.

## Consequences

- `repositories` are centrally cataloged with `owner_team_id`, visibility (`organization_public_ro`, `project_scoped`, `team_scoped`) and `allowed_project_ids`; `products` group repositories many-to-many; `repository_dependencies` form a DAG protected by optimistic CAS on `dag_versions` in XTDB, and `ChangeSet` `merge_order` is a deterministic topological sort.
- Nodes keep a per-organization encrypted bare/mirror cache with partial clone; `ro` repositories are mounted read-only from a snapshot, `rw` repositories are isolated CoW copies in `/workspace/rw/<slug>` on branch `agent/<task_id>/<run_id>/<current_attempt>/<branch_repository_token>`. The host never runs `git` inside `/workspace/rw` after sandbox start.
- Agents discover repositories via MCP `repository.catalog_search`, request access via `repository.request_access`, and auto-approved `ro` access is recorded as `jit_repository_attached` with `commit_sha` in `context_manifest_events` and `audit_events`. `rw` or closed `ro` requests create `approvals` records, move the run to `waiting_human` with a full `/workspace/rw` snapshot, and send a trusted `ApprovalCard`.
- The host-side Git gateway parses pkt-line `git-receive-pack`, validates the packfile in an isolated temporary object store, requires the exact expected branch, verifies fast-forward, rejects push options/tags/notes/deletes, serializes pushes and uses `--force-with-lease`.
- All affected `rw` repositories of the main task and delegated subtasks are combined in one `ChangeSet` with a multi-repository diff filtered by project/repository ACL and a merge order driven by `repository_dependencies`.

## References

- Spec §0 "Key architectural decisions" summary table (Multi-repository work (200+ repositories))
- Spec §3.3 (data ownership matrix: repositories, products, `change_sets`), §6.3 (scoped MCP tools), §6.6 (multi-repository workspace, mirror cache, Git gateway, JIT access and `ChangeSet`)
- Spec §12 (risks: mirror cache disk management and related MR merge order)
- Related ADRs: ADR-0012, ADR-0015
