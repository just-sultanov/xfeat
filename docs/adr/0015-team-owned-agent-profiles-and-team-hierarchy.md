# ADR-0015: Team-owned agent profiles, optional team hierarchy, `skill_bundles` and `delegation_policy`

- Status: Accepted
- Date: 2026-12-26
- Deciders: XFeat architecture (initial baseline)

## Context

Each team should own and maintain its agents (CLI harness, sandbox image, skills) rather than relying on a central catalog. Teams also form a real organizational structure, so an optional hierarchy lets descendant teams inherit baseline skill bundles, aggregate quotas/budgets and escalate approvals to parent leads. Inheritance must not leak access rights: users have personal PATs and explicit project roles, so belonging to a parent or child team must never grant implicit access to another team's projects, repositories or secrets. Cross-team delegation must avoid privilege escalation and confused-deputy problems, and skill/system-prompt formats differ between CLI harnesses, which remains a compatibility risk.

## Decision

Team-owned profiles with `owner_team_id` (UUID), optional team nesting `teams.parent_team_id` (up to 5 levels, `depth <= 4`, cycle protection via `dag_versions`) for inheriting base `skill_bundles`, aggregate team quotas/budgets and escalation of `approvals` to leads (`team_memberships` with `team_role = 'lead'`) of the parent unit — with a strict prohibition on inheriting access rights to projects, repositories, secrets and personal access tokens (PAT); a universal skill projector and cross-team delegation via DAG and server-side `approvals`.

## Consequences

- Teams own `agents` profiles (`owner_team_id`) with `agent_runtime_kind`, `sandbox_image`, `SandboxPolicy`, `node_selector_json`, `default_repositories_json`, team MCP servers and `skills_refs_json`; GitOps synchronization from `xfeat-agent.toml` is supported. Direct assignment of `tasks.assigned_agent_id` from another project is forbidden.
- Inherited `default_skill_bundles_json` are merged top-down and resolved into `skills_lock_sha256`; the universal skill projector in `xfeat-runtime` projects the resulting set into the selected harness layout (`.claude/skills/`, `.codex/`, `.gemini/skills/`).
- `scope_kind = 'team'` budgets act as aggregate ceilings for the whole subtree and are checked at every ancestor level; unanswered approvals escalate to parent team leads after `approval_escalation_timeout_sec`, with mandatory RBAC validation on `target_project_id`.
- Cross-team delegation follows `delegation_policy`: `auto_accept` is permitted only for explicitly allowed caller projects (`allowed_caller_project_ids`) or when the triggering member has rights to target repositories; otherwise a server-side `approvals` record is required. Callers can never change another agent's `SandboxPolicy` or see its secrets.
- `context_manifests` record `agent_profile_version` and `skills_lock_sha256`.
- Differences in skill formats and system prompts between CLI harnesses remain a product/engineering risk handled by the universal projector.

## References

- Spec §0 "Key architectural decisions" summary table (Team agent profiles, team hierarchy and delegation)
- Spec §3.3 (data ownership matrix: teams, team agent profiles and skill bundles), §5.1 (naming: `owner_team_id`, `agent_runtime_kind`, `ChangeSet`), §6.7 (team agent profiles, optional team hierarchy, universal skill projector and cross-team delegation)
- Spec §6.8 (budgets and hierarchy), §12 (risks: differences in skill formats and system prompts between CLI harnesses)
- Related ADRs: ADR-0010, ADR-0014, ADR-0017
