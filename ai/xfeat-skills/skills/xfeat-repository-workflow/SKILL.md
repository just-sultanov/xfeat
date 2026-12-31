---
name: xfeat-repository-workflow
description: Use when working on, editing, reviewing, or starting any task in the XFeat repository, including picking up an XF GitHub issue, docs/specification changes, and future Rust implementation. Consult this skill before changing docs, specs, configuration, or code so the repository workflow, mise command surface, evidence conventions, authoritative sources, revision-7 invariants, full-name rules, ADR/issue/traceability synchronization, and APM-managed skills are followed.
---

# XFeat repository workflow

## Orient before changing anything

1. Check the current repository state (`git status`, root listing). The repository is at **Ready for Implementation (Core v0.1)** after the Block 0 core launch gate (`XF-14`), and Block 1 starts with `XF-15`. Block 0 prototypes remain under `crates/xfeat-*` while production crates are added by tasks. Use `mise run setup`, `mise run check`, `mise run rust:check`, `mise run typos:lint`, `mise run test:integration -- -p xfeat-xtdb`, `mise run test:system:backup-restore`, `mise run test:system:macos-microvm` and `mise run dev:up`; do not run or invent commands that do not exist.
2. Read the relevant sources instead of guessing:
   - `AGENTS.md` — compact repository guidance.
   - `docs/README.md` and `docs/architecture/overview.md` — entry points.
   - `docs/glossary.md` — canonical domain names.
   - `docs/reference/review-r7.md` and `docs/reference/review-controls.md` — normative revision-7 contracts; they override earlier text on conflict.
   - `docs/architecture/api-contracts.md` — planned crate layout, REST/WSS/gRPC/MCP contracts, naming of config files, roles, buckets.
   - `docs/reference/database/postgres-schema.sql` and `xtdb-schema.sql` — reference DDL/record schemas, not migrations.
   - `docs/process/issue-workflow.md` and `docs/spikes/README.md` — task lifecycle, identifiers, labels, and evidence conventions.
   - [Testing](../../../../docs/process/testing.md) and [ADR-0022](../../../../docs/adr/0022-three-layer-test-architecture.md) — three-layer test architecture, layer commands, container isolation and CI matrix.
3. Treat vendor-specific claims as unverified until closed by spikes in `docs/planning/roadmap.md`. Never present specification text as implemented.

## Task start/finish protocol

Follow this for every `XF-<N>` task; the canonical process is `docs/process/issue-workflow.md`.

1. **Pick and read.** Take the next unblocked `XF-<N>` from `docs/planning/roadmap.md` and the issue's `Dependencies` checklist. Read the GitHub issue (`gh issue view <N>`): _What to do_, _Definition of Done_, _Crates / files_, _Dependencies_, _Revision 7 review controls_. Open the owning `R7-*` rows in `docs/reference/review-controls.md` and the docs/ADRs they cite. Precedence on conflict: `review-r7.md` + `review-controls.md` → `docs/` → issue text. If a dependency is still open, do not start the task.
2. **Mark in progress.** Keep a local checklist `.plans/XF-<N>.md` (gitignored; one step open at a time, updated at every transition). Set the GitHub Project status to `In Progress`.
3. **Work and record evidence.** Keep commits scoped and reference the issue as `#<N>` (`Closes #<N>` in the closing commit or PR). Write spike, gate, and clearance evidence to `docs/spikes/XF-<N>.md` (see `docs/spikes/README.md`): question/gate, environment with exact versions/digests and commit, reproducible `mise` command, concise evidence excerpts, outcome (`go`/`no-go`/`restricted`) and fallback plan. Raw logs, screenshots and binary dumps are not committed: keep transient output under `target/`, and before attaching any log to an issue or pull request run `mise run evidence:redact -- <file>` and verify `grep -nE '~/|/(home|Users)/' <file>` finds no matches; the in-task redact pipeline does not cover mise's own invocation header. When a spike exercises reference DDL/YAML examples (`docs/reference/database/*.sql`, `ATTACH` snippets in `docs/domain-model.md`), validate them against the exact pinned image tag and digest and sync the reference schema in the same change. Clearance checks such as `R7-BRAND-01` record check date, target jurisdictions and Nice classes, scope, result, owner, and receipt link; never commit secrets or payment data. When `fnox.toml` is involved, validate `mise run fnox:check` from an isolated copy with no parent/global `fnox.toml` so local configuration cannot mask a missing project provider.
4. **Finish and open the pull request.** Verify every _Definition of Done_ item with exact commands and results; prose alone never closes a task. After edits run `mise run fmt` (Markdown, JSON, SQL, Rust and mise configuration) before `mise run check`. If a requirement, version pin, DDL, RBAC rule, API contract, or retention rule changed, apply the synchronization rule below in the same change. Post the evidence summary on the issue (commands, results, artifact links, remaining `[REQUIRES VERIFICATION]` items), tick dependency checkboxes in issues that depend on it, and open a pull request whose body contains `Closes #<N>`. Do not close the issue manually before merge when the pull request is the closing change. Use `Refs #<N>` only for follow-ups to an already-closed issue.
5. **Close out after merge (mandatory).** Merging the pull request is not the end of a task. Immediately after merge:
   - switch to `main`, `git pull --ff-only`, and delete the merged branch locally and remotely;
   - verify the issue is `CLOSED` with reason `COMPLETED` (`gh issue view <N> --json state,stateReason,projectItems`); close it explicitly with the evidence summary if the closing keyword was missing, or keep it open and state what remains;
   - set the GitHub Project status to `Done` and verify it. Closing an issue does NOT update the Project card; if the token lacks the `project` scope, run `gh auth refresh -s project` instead of leaving the card `In Progress`;
   - confirm the final evidence summary is posted and dependent issue checkboxes are ticked;
   - mark every item in `.plans/XF-<N>.md` complete and record results and a short reflection.

   A task is not done while the issue is open, the Project card is not `Done`, dependencies are unticked, or the local plan still has open items. Never report a task as finished before this close-out passes.

## Change rules

- `docs/` is English. Keep issue/work item identifiers as `XF-<N>` (N = GitHub issue number); reference issues in commits/PRs as `#<N>`.
- Issue titles, commit messages, and pull request titles and bodies follow the naming rules in `docs/process/issue-workflow.md` (`## Issue, commit and pull request naming`): Conventional Commits for commits and PR titles, `[XF-<N>]` issue titles, and `Closes #<N>` in closing PR bodies.
- If a requirement, version pin, DDL, RBAC rule, API contract, or retention rule changes, update together:
  1. affected `docs/` chapter;
  2. an ADR if the decision changes;
  3. linked GitHub Issue acceptance criteria and any `R7-*` control mapping;
  4. `docs/planning/traceability.md` / `docs/planning/roadmap.md` IDs where affected.
- Accepted ADRs are immutable in Context/Decision/Consequences. Add a new next-numbered ADR, set the old one to `Superseded by ADR-NNNN` or `Amended by ADR-NNNN`, and update `docs/adr/README.md`. Never reuse or delete ADR numbers.
- Never introduce `Makefile`, `justfile`, or third-party task runners. Toolchains, secrets, and commands are exclusively `mise` (`mise.toml`, `mise-tasks/`) and `fnox` (`fnox.toml`) per ADR-0016. Canonical naming-lint command: `mise run typos:lint`.
- Run repository commands through `mise run <task>`; discover project tasks with `mise tasks --no-global`. Do not invoke `cargo`, `rustc`, `fnox`, `apm`, `protoc`, `sqlx` or project linters directly. For a one-off invocation of a pinned tool with no task, use `mise exec -- <tool> ...`. Individual Rust tasks are `rust:fmt`, `rust:fmt:check`, `rust:clippy`, `rust:test`, `rust:build`; `rust:check` combines the validation steps.
- Tests follow the three-layer architecture in [Testing](../../../../docs/process/testing.md) (ADR-0022): unit, integration and system. The implemented command surface is `mise run test:unit`, `mise run test:integration` (with `-- -p <crate>` argument forwarding), `mise run test`, `mise run test:system` and `mise run test:system:<suite>`; `mise run rust:test` delegates to `test:unit`, and the tasks are discoverable with `mise tasks --no-global`. Permanent tests belong in the unit, integration or system layer rather than a spike shell-harness task (the legacy `mise-tasks/spike/` harness has been removed) and are never guarded by `#[ignore]` for a shell harness; `docs/spikes/XF-<N>.md` is historical evidence, not a test harness location.
- Planned crate boundaries (`docs/architecture/api-contracts.md`): `xfeat-core` owns domain types/constants, `xfeat-proto` owns wire contracts, `xfeat-server` is library+control-plane binary, `xfeat-worker` is a separate daemon (1 process = 1 server), and UI crates `xfeat-ui-state`/`xfeat-ui-a2ui`/`xfeat-ui-term` must stay GPU/GPUI-free.

## Domain and naming guardrails

- Use full canonical names without abbreviations across SQL, Rust, JSON/CBOR/Protobuf, REST, MCP, S3 keys, and audit: `organization_id`, `projection_*`, `repository_id`, `repository_dependencies`, `change_sets`/`change_set_id`, `owner_team_id`, `secret_id`.
- Forbidden synonyms (checked by `mise run typos:lint` via `_typos.toml`): short forms of `organization`, `repository`, `project` and `change_set` words in any identifier case. Because `typos` tokenizes words rather than matching raw substrings, `projection_*`, `projector`, `report`, `organization` and `repository` are unaffected — this is tokenization, not an exclusion. Machine-enforced token corrections also include the `c`+`x` shorthand -> `ctx`, British-to-American spelling corrections (including British spellings of the canonical `-ization` nouns and `catalog`/`license`/`fulfillment`/`analog`/`artifact`; see `_typos.toml` for the exact list), and identity entries `rto`, `rpo` and `edn`. The glossary's standard technical-abbreviation allowlist is a review rule and is not encoded in `_typos.toml` except `rto`/`rpo`/`edn`.
- Review-only rules `typos` cannot safely enforce: field names never use `_md`/`_json` suffixes; use `reference`/`references` instead of `ref`/`refs` in identifiers (Git wire `refs/...`, `refname`, `refspec` and `oid` exempt); tokens spanning `/` (path-like strings such as `repo/src` or `org/user`) are skipped by `typos` and remain review rules; role values are domain-prefixed (`organization_owner`, `organization_admin`, `organization_member`, `organization_auditor`, `project_admin`, `project_member`, `project_viewer`, `team_lead`, `team_member`), never bare `owner`/`admin`/`member`/`auditor`/`viewer`/`lead` in contracts or docs; local short Rust names are allowed only for `ctx`, `dir`, `env` and `arg` (`args`) — other local names are full words and public APIs and DB/JSON/Protobuf fields use full names (`context`, `directory`, `environment`, `argument`). The `c`+`x` shorthand is machine-enforced to `ctx`, not part of the review-only allowlist.
- Do not mix identity domains: `UserId` (`*_user_id`, global `users.id`) is PostgreSQL IAM/operational tables only; `OrganizationMemberId` (`*_organization_member_id`, and `actor_id` for `organization_member`) is used across XTDB domain tables, `audit_events`, and `run_queue`. Mapping happens only at the `xfeat-server` boundary.
- All entities use UUIDv7. Runtime selection always uses `agent_runtime_kind` with the glossary dictionary; `agents.agent_runtime_kind` takes priority and conflicting `tasks.node_selector` values return `422`.
- Translation/localization of skill instructions must not rename domain identifiers or contradict these rules; keep project docs and skills in English unless the user explicitly requests another language.

## Revision-7 invariants

- Compute is at-least-once with fencing and one active fencing epoch, not exactly-once.
- PostgreSQL RLS and tenant-bound `SECURITY DEFINER` functions use the signed `app.tenant_organization_id()`/`app.tenant_user_id()` context, never a bare `app.organization_id` GUC. New `SECURITY DEFINER` functions require a threat review.
- Projector barriers advance only from `last_applied_tx_id`; gaps yield `X-Stale-Read`/degraded, never false freshness.
- API contracts are machine-checkable (OpenAPI 3.1, Protobuf, WebSocket CBOR schemas, MCP tool schemas); Markdown endpoint tables are only catalogs.
- Pseudonymous IDs/HMAC values in WORM audit and the Erasure Ledger remain potentially personal data; never label them "0 PII". `completed` erasure covers only the XFeat-controlled scope.
- Raw secrets never enter sandboxes, PTYs, prompts, artifacts, logs, or OTel; proxies and Git signing run host-side (ADR-0012).

## APM-managed skills

- Project skills are managed by APM. `apm.yml` and `apm.lock.yaml` are committed; `.agents/skills/` and `.opencode/agents/` are generated by APM and gitignored. After a fresh clone, run `mise run setup` (pinned tools, git hooks and locked APM sync), or `mise run apm:sync` alone to re-materialize the deployments. Never hand-edit generated files.
- Project-specific skills live in `ai/xfeat-skills/skills/`. To add a local skill, create `ai/xfeat-skills/skills/<name>/SKILL.md`, then run `mise run apm:install` and commit the updated `apm.lock.yaml` (the lock records the local dependency content hash).
- To add an upstream skill/package, add a pinned dependency (tag or commit SHA) to `apm.yml`, run `mise run apm:install`, and commit the manifest and lockfile. Reproduce with `mise run apm:sync`; check integrity with `mise run apm:audit`.
- Do not commit `apm_modules/`, `.agents/`, or `.opencode/agents/` — they are generated deployments.
- Prefer adapting behavior through local skills instead of editing generated upstream skills. If an upstream patch is truly required, use APM's patch workflow and keep it documented.
